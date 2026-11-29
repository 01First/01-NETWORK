// 01 Chain 存储层：本地目录后端、多节点 HTTP 存储节点、复制与修复。
// 链上只保存密文的 content_hash 与存储清单；任何后端都看不到明文。
import { createServer, request as httpRequest } from 'node:http';
import { createServer as createHttpsServer, request as httpsRequest } from 'node:https';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import {
  hashBytes, hex, unhex, random, encrypt, decrypt, kemWrap, kemUnwrap,
  encode as cborEncode, sign, verify, keygen, storageNodeAddress,
} from './crypto.mjs';
import { encode, decodeShards } from './erasure.mjs';
import {
  DEFAULT_CHUNK_SIZE,
  buildMerkleTree,
  challengeIndices,
  chunkBytes,
  proveChunks,
  verifyChunkResponses,
} from './por.mjs';

const MAX_BODY_BYTES = 16 * 1024 * 1024;
const HASH_PATTERN = /^[0-9a-f]{64}$/;

function sendJson(res, status, body) {
  const payload = Buffer.from(JSON.stringify(body));
  res.writeHead(status, { 'content-type': 'application/json', 'content-length': payload.length });
  res.end(payload);
}

function readBody(req, limit = MAX_BODY_BYTES) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > limit) {
        reject(new Error('body too large'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

export function createStorageNodeIdentity() {
  const keys = keygen(1);
  return {
    alg: 1,
    publicKey: keys.publicKey,
    secretKey: keys.secretKey,
    nodeId: storageNodeAddress({ alg: 1, publicKey: keys.publicKey }),
  };
}

export function loadOrCreateStorageNodeIdentity(path) {
  if (existsSync(path)) {
    const stored = JSON.parse(readFileSync(path, 'utf8'));
    if (!stored.publicKey || !stored.secretKey || !stored.nodeId) {
      throw new Error('invalid storage node identity file');
    }
    return stored;
  }
  const identity = createStorageNodeIdentity();
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, JSON.stringify(identity, null, 2), { mode: 0o600 });
  return identity;
}

function signedEnvelope(domain, identity, fields) {
  const body = { domain, node_id: identity.nodeId, ...fields };
  return { ...body, signature: sign(1, cborEncode(body), identity.secretKey) };
}

export function verifySignedEnvelope(publicKey, envelope, domain) {
  if (!envelope || typeof envelope !== 'object') return false;
  const { signature, ...body } = envelope;
  if (!signature || body.domain !== domain) return false;
  return verify(1, signature, cborEncode(body), publicKey);
}

function writeDigest({ contentHash, shardIndex = null, size, nonce }) {
  return cborEncode({
    domain: '01:storage-write:v1',
    content_hash: contentHash,
    shard_index: shardIndex,
    size,
    nonce,
  });
}

export class LocalDirBackend {
  constructor(dir) {
    this.dir = dir;
    this.name = `local:${dir}`;
    this.supportsPor = true;
    mkdirSync(dir, { recursive: true });
  }

  async put(contentHash, bytes) {
    if (!HASH_PATTERN.test(contentHash)) throw new Error('invalid content hash');
    if (hex(hashBytes(bytes)) !== contentHash) throw new Error('content hash mismatch');
    writeFileSync(join(this.dir, `${contentHash}.bin`), bytes, { mode: 0o600 });
    return contentHash;
  }

  async get(locator) {
    return readFileSync(join(this.dir, `${locator}.bin`));
  }

  async challenge(locator, indices, chunkSize = DEFAULT_CHUNK_SIZE) {
    const bytes = readFileSync(join(this.dir, `${locator}.bin`));
    return proveChunks(bytes, chunkSize, indices);
  }

  async putShard(contentHash, index, bytes) {
    if (!HASH_PATTERN.test(contentHash)) throw new Error('invalid content hash');
    if (!Number.isInteger(index) || index < 0) throw new Error('invalid shard index');
    const locator = `${contentHash}.${index}`;
    writeFileSync(join(this.dir, `${locator}.shard`), bytes, { mode: 0o600 });
    return locator;
  }

  async getShard(locator) {
    if (!/^[0-9a-f]{64}\.\d+$/.test(locator)) throw new Error('invalid shard locator');
    return readFileSync(join(this.dir, `${locator}.shard`));
  }

  async challengeShard(locator, indices, chunkSize = DEFAULT_CHUNK_SIZE) {
    const bytes = await this.getShard(locator);
    return proveChunks(bytes, chunkSize, indices);
  }
}

export class HttpStorageServer {
  constructor({
    dir,
    host = '127.0.0.1',
    port = 0,
    tls = null,
    identity = null,
    writeAllowlist = null,
  }) {
    this.backend = new LocalDirBackend(dir);
    this.host = host;
    this.port = port;
    this.url = null;
    this.server = null;
    this.tls = tls;
    this.identity = identity;
    this.writeAllowlist = null;
    if (writeAllowlist) {
      if (!Array.isArray(writeAllowlist) || writeAllowlist.length === 0) {
        throw new Error('writeAllowlist must be a non-empty array');
      }
      this.writeAllowlist = new Map(
        writeAllowlist.map((entry) => {
          if (!entry || ![1, 2, 3].includes(entry.alg) || typeof entry.publicKey !== 'string') {
            throw new Error('invalid write allowlist entry');
          }
          return [entry.publicKey, entry.alg];
        }),
      );
    }
  }

  _authorizeWrite(req, { contentHash, shardIndex = null, size, nonce }) {
    if (!this.writeAllowlist) return true;
    const publicKey = req.headers['x-01-writer'];
    const signature = req.headers['x-01-write-sig'];
    if (typeof publicKey !== 'string' || typeof signature !== 'string') return false;
    const alg = this.writeAllowlist.get(publicKey);
    if (!alg) return false;
    return verify(
      alg,
      signature,
      writeDigest({ contentHash, shardIndex, size, nonce }),
      publicKey,
    );
  }

  async start() {
    const handler = (req, res) => {
      this._handle(req, res).catch((error) => {
        sendJson(res, 500, { error: error.message });
      });
    };
    this.server = this.tls
      ? createHttpsServer(this._tlsOptions(), handler)
      : createServer(handler);
    await new Promise((resolve, reject) => {
      this.server.once('error', reject);
      this.server.listen(this.port, this.host, () => {
        this.server.removeListener('error', reject);
        resolve();
      });
    });
    const scheme = this.tls ? 'https' : 'http';
    this.url = `${scheme}://${this.host}:${this.server.address().port}`;
    return this;
  }

  _tlsOptions() {
    const options = {
      key: readFileSync(this.tls.key),
      cert: readFileSync(this.tls.cert),
    };
    if (this.tls.ca) options.ca = readFileSync(this.tls.ca);
    if (this.tls.requestCert) options.requestCert = true;
    if (this.tls.rejectUnauthorized !== undefined) {
      options.rejectUnauthorized = this.tls.rejectUnauthorized;
    }
    return options;
  }

  // 不中断监听地轮换证书；mTLS 的 CA 也可一起更新。
  rotateTls({ key, cert, ca = null }) {
    if (!this.server || !this.tls) throw new Error('TLS is not active');
    const context = { key: readFileSync(key), cert: readFileSync(cert) };
    if (ca) context.ca = readFileSync(ca);
    this.server.setSecureContext(context);
    this.tls = { ...this.tls, key, cert, ca };
    this.rotatedAt = new Date().toISOString();
    return this.rotatedAt;
  }

  _receipt(fields) {
    if (!this.identity) return null;
    return signedEnvelope('01:storage-receipt:v1', this.identity, {
      timestamp: new Date().toISOString(),
      ...fields,
    });
  }

  _porResponse(fields) {
    if (!this.identity) return fields;
    return signedEnvelope('01:storage-por:v1', this.identity, {
      timestamp: new Date().toISOString(),
      ...fields,
    });
  }

  async stop() {
    if (!this.server) return;
    const server = this.server;
    this.server = null;
    await new Promise((resolve) => server.close(resolve));
  }

  async _handle(req, res) {
    const url = new URL(req.url, 'http://localhost');
    const parts = url.pathname.split('/').filter(Boolean);

    if (req.method === 'GET' && url.pathname === '/health') {
      sendJson(res, 200, {
        status: 'ok',
        backend: this.backend.name,
        node_id: this.identity?.nodeId ?? null,
        tls: Boolean(this.tls),
      });
      return;
    }

    if (parts[0] === 'blob' && parts.length === 2) {
      const contentHash = parts[1];
      if (!HASH_PATTERN.test(contentHash)) {
        sendJson(res, 400, { error: 'invalid content hash' });
        return;
      }
      if (req.method === 'PUT') {
        const body = await readBody(req);
        const nonce = req.headers['x-01-nonce'] ?? null;
        if (!this._authorizeWrite(req, { contentHash, size: body.length, nonce })) {
          sendJson(res, 403, { error: 'write not authorized' });
          return;
        }
        const locator = await this.backend.put(contentHash, new Uint8Array(body));
        sendJson(res, 200, {
          stored: locator,
          size: body.length,
          receipt: this._receipt({
            content_hash: contentHash,
            size: body.length,
            nonce: req.headers['x-01-nonce'] ?? null,
          }),
        });
        return;
      }
      if (req.method === 'GET') {
        try {
          const bytes = await this.backend.get(contentHash);
          res.writeHead(200, { 'content-type': 'application/octet-stream', 'content-length': bytes.length });
          res.end(bytes);
        } catch {
          sendJson(res, 404, { error: 'blob not found' });
        }
        return;
      }
    }

    if (parts[0] === 'shard' && parts.length === 3) {
      const contentHash = parts[1];
      const shardIndex = Number(parts[2]);
      if (!HASH_PATTERN.test(contentHash) || !Number.isInteger(shardIndex) || shardIndex < 0) {
        sendJson(res, 400, { error: 'invalid shard key' });
        return;
      }
      if (req.method === 'PUT') {
        const body = await readBody(req);
        const nonce = req.headers['x-01-nonce'] ?? null;
        if (!this._authorizeWrite(req, {
          contentHash,
          shardIndex,
          size: body.length,
          nonce,
        })) {
          sendJson(res, 403, { error: 'write not authorized' });
          return;
        }
        const locator = await this.backend.putShard(contentHash, shardIndex, new Uint8Array(body));
        sendJson(res, 200, {
          stored: locator,
          size: body.length,
          receipt: this._receipt({
            content_hash: contentHash,
            shard_index: shardIndex,
            shard_hash: hex(hashBytes(body)),
            size: body.length,
            nonce: req.headers['x-01-nonce'] ?? null,
          }),
        });
        return;
      }
      if (req.method === 'GET') {
        try {
          const bytes = await this.backend.getShard(`${contentHash}.${shardIndex}`);
          res.writeHead(200, { 'content-type': 'application/octet-stream', 'content-length': bytes.length });
          res.end(bytes);
        } catch {
          sendJson(res, 404, { error: 'shard not found' });
        }
        return;
      }
    }

    if (req.method === 'POST' && url.pathname === '/shard-challenge') {
      const body = JSON.parse((await readBody(req)).toString('utf8'));
      if (!/^[0-9a-f]{64}\.\d+$/.test(body.locator ?? '')) {
        sendJson(res, 400, { error: 'invalid shard locator' });
        return;
      }
      if (!Array.isArray(body.indices) || body.indices.length === 0) {
        sendJson(res, 400, { error: 'indices required' });
        return;
      }
      const chunkSize = Number(body.chunk_size ?? DEFAULT_CHUNK_SIZE);
      const response = await this.backend.challengeShard(body.locator, body.indices, chunkSize);
      sendJson(res, 200, this._porResponse({
        locator: body.locator,
        indices: body.indices,
        nonce: body.nonce ?? null,
        ...response,
      }));
      return;
    }

    if (req.method === 'POST' && url.pathname === '/challenge') {
      const body = JSON.parse((await readBody(req)).toString('utf8'));
      if (!HASH_PATTERN.test(body.locator ?? '')) {
        sendJson(res, 400, { error: 'invalid locator' });
        return;
      }
      if (!Array.isArray(body.indices) || body.indices.length === 0) {
        sendJson(res, 400, { error: 'indices required' });
        return;
      }
      const chunkSize = Number(body.chunk_size ?? DEFAULT_CHUNK_SIZE);
      const response = await this.backend.challenge(body.locator, body.indices, chunkSize);
      sendJson(res, 200, this._porResponse({
        locator: body.locator,
        indices: body.indices,
        nonce: body.nonce ?? null,
        ...response,
      }));
      return;
    }

    sendJson(res, 404, { error: 'not found' });
  }
}

export class HttpStorageClient {
  constructor(baseUrl, {
    nodeId = null,
    publicKey = null,
    tlsFingerprint = null,
    tlsFingerprints = null,
    ca = null,
    clientCert = null,
    clientKey = null,
    jurisdiction = null,
    writer = null,
  } = {}) {
    this.baseUrl = baseUrl.replace(/\/$/, '');
    this.name = `http:${this.baseUrl}`;
    this.supportsPor = true;
    this.nodeId = nodeId;
    this.publicKey = publicKey;
    const pins = tlsFingerprints ?? (tlsFingerprint ? [tlsFingerprint] : []);
    if (!Array.isArray(pins)) throw new Error('tlsFingerprints must be an array');
    this.tlsFingerprints = new Set(
      pins.map((pin) => String(pin).replace(/:/g, '').toLowerCase()),
    );
    this.ca = ca;
    if (Boolean(clientCert) !== Boolean(clientKey)) {
      throw new Error('clientCert and clientKey must be provided together');
    }
    this.clientCert = clientCert;
    this.clientKey = clientKey;
    this.jurisdiction = /^[A-Z]{2}$/.test(jurisdiction ?? '') ? jurisdiction : null;
    if (writer && (
      ![1, 2, 3].includes(writer.alg) ||
      typeof writer.publicKey !== 'string' ||
      typeof writer.secretKey !== 'string'
    )) {
      throw new Error('invalid storage writer identity');
    }
    this.writer = writer;
  }

  _writeHeaders(fields) {
    const headers = { 'x-01-nonce': fields.nonce };
    if (this.writer) {
      headers['x-01-writer'] = this.writer.publicKey;
      headers['x-01-write-sig'] = sign(
        this.writer.alg,
        writeDigest(fields),
        this.writer.secretKey,
      );
    }
    return headers;
  }

  async _request(path, { method = 'GET', headers = {}, body = null, raw = false } = {}) {
    const url = new URL(`${this.baseUrl}${path}`);
    return await new Promise((resolve, reject) => {
      const request = (url.protocol === 'https:' ? httpsRequest : httpRequest)(
        url,
        {
          method,
          headers,
          agent: false,
          ca: this.ca ?? undefined,
          cert: this.clientCert ?? undefined,
          key: this.clientKey ?? undefined,
          rejectUnauthorized: this.tlsFingerprints.size ? false : true,
        },
        (response) => {
          if (this.tlsFingerprints.size && url.protocol === 'https:') {
            const certificate = response.socket.getPeerCertificate();
            const actual = String(certificate.fingerprint256 ?? '').replace(/:/g, '').toLowerCase();
            if (!this.tlsFingerprints.has(actual)) {
              response.destroy();
              reject(new Error('TLS certificate fingerprint mismatch'));
              return;
            }
          }
          const chunks = [];
          response.on('data', (chunk) => chunks.push(chunk));
          response.on('end', () => {
            const buffer = Buffer.concat(chunks);
            if (!response.statusCode || response.statusCode < 200 || response.statusCode >= 300) {
              reject(
                new Error(
                  `storage request failed: ${response.statusCode} ${buffer.toString('utf8').slice(0, 200)}`,
                ),
              );
              return;
            }
            resolve(raw ? new Uint8Array(buffer) : JSON.parse(buffer.toString('utf8')));
          });
        },
      );
      request.on('error', reject);
      if (body) request.write(body);
      request.end();
    });
  }

  _verifyReceipt(receipt, expected) {
    if (!this.publicKey) return;
    if (!receipt) throw new Error('missing storage node receipt');
    if (!verifySignedEnvelope(this.publicKey, receipt, '01:storage-receipt:v1')) {
      throw new Error('invalid storage node receipt signature');
    }
    if (this.nodeId && receipt.node_id !== this.nodeId) throw new Error('storage node id mismatch');
    for (const [key, value] of Object.entries(expected)) {
      if (String(receipt[key]) !== String(value)) throw new Error(`storage receipt ${key} mismatch`);
    }
  }

  _verifyPor(response, expected) {
    if (!this.publicKey) return;
    if (!verifySignedEnvelope(this.publicKey, response, '01:storage-por:v1')) {
      throw new Error('invalid storage PoR signature');
    }
    if (this.nodeId && response.node_id !== this.nodeId) throw new Error('storage node id mismatch');
    for (const [key, value] of Object.entries(expected)) {
      if (String(response[key]) !== String(value)) throw new Error(`storage PoR ${key} mismatch`);
    }
  }

  async put(contentHash, bytes) {
    const nonce = hex(random(16));
    const body = await this._request(`/blob/${contentHash}`, {
      method: 'PUT',
      headers: {
        'content-type': 'application/octet-stream',
        ...this._writeHeaders({ contentHash, size: bytes.length, nonce }),
      },
      body: Buffer.from(bytes),
    });
    this._verifyReceipt(body.receipt, { content_hash: contentHash, size: bytes.length, nonce });
    return body.stored;
  }

  async get(locator) {
    return this._request(`/blob/${locator}`, { raw: true });
  }

  async challenge(locator, indices, chunkSize) {
    const nonce = hex(random(16));
    const response = await this._request('/challenge', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ locator, indices, chunk_size: chunkSize, nonce }),
    });
    this._verifyPor(response, { locator, nonce, indices: String(indices) });
    return response;
  }

  async putShard(contentHash, index, bytes) {
    const nonce = hex(random(16));
    const body = await this._request(`/shard/${contentHash}/${index}`, {
      method: 'PUT',
      headers: {
        'content-type': 'application/octet-stream',
        ...this._writeHeaders({ contentHash, shardIndex: index, size: bytes.length, nonce }),
      },
      body: Buffer.from(bytes),
    });
    this._verifyReceipt(body.receipt, {
      content_hash: contentHash,
      shard_index: index,
      shard_hash: hex(hashBytes(bytes)),
      size: bytes.length,
      nonce,
    });
    return body.stored;
  }

  async getShard(locator) {
    const [contentHash, index] = locator.split('.');
    return this._request(`/shard/${contentHash}/${index}`, { raw: true });
  }

  async challengeShard(locator, indices, chunkSize) {
    const nonce = hex(random(16));
    const response = await this._request('/shard-challenge', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ locator, indices, chunk_size: chunkSize, nonce }),
    });
    this._verifyPor(response, { locator, nonce, indices: String(indices) });
    return response;
  }

  async health() {
    const body = await this._request('/health');
    return body.status === 'ok';
  }
}

// 纠删码存储集群：k 份数据 + m 份校验，任意 k 份可恢复。
// 每个分片落到一个独立后端，分片内用 Merkle PoR 抽检；丢失的分片可自动重建并迁到备用节点。
export class ErasureStorageCluster {
  constructor({
    backends,
    dataShards = 10,
    parityShards = 6,
    chunkSize = DEFAULT_CHUNK_SIZE,
    sampleChunks = 2,
    placementPolicy = null,
  }) {
    if (!Array.isArray(backends) || backends.length === 0) throw new Error('backends required');
    const names = new Set(backends.map((backend) => backend.name));
    if (names.size !== backends.length) throw new Error('backend names must be unique');
    if (!Number.isInteger(dataShards) || !Number.isInteger(parityShards)) {
      throw new Error('invalid shard parameters');
    }
    if (dataShards < 1 || parityShards < 1) throw new Error('data and parity shards must be positive');
    const shardCount = dataShards + parityShards;
    if (shardCount > 255) throw new Error('too many shards');
    if (backends.length < shardCount) {
      throw new Error(`need at least ${shardCount} backends, got ${backends.length}`);
    }
    this.backends = backends;
    this.dataShards = dataShards;
    this.parityShards = parityShards;
    this.shardCount = shardCount;
    this.chunkSize = chunkSize;
    this.sampleChunks = sampleChunks;
    this.placementPolicy = placementPolicy;
    if (placementPolicy) {
      const minCountries = placementPolicy.minCountries ?? 3;
      const maxPerCountry = placementPolicy.maxPerCountry ?? Math.ceil(shardCount / 3);
      if (!Number.isInteger(minCountries) || minCountries < 1) throw new Error('invalid minCountries');
      if (!Number.isInteger(maxPerCountry) || maxPerCountry < 1) throw new Error('invalid maxPerCountry');
      if (minCountries * maxPerCountry < shardCount) {
        throw new Error('placement policy cannot fit all shards across the required countries');
      }
      const countries = [...new Set(this.backends.map((backend) => backend.jurisdiction ?? 'XX'))];
      if (countries.length < minCountries) {
        throw new Error(`need ${minCountries} jurisdictions, got ${countries.length}`);
      }
      const capacity = countries.reduce((total, country) => {
        const nodes = this.backends.filter((backend) => (backend.jurisdiction ?? 'XX') === country).length;
        return total + Math.min(nodes, maxPerCountry);
      }, 0);
      if (capacity < shardCount) {
        throw new Error(`jurisdiction capacity ${capacity} is below ${shardCount} shards`);
      }
      this.minCountries = minCountries;
      this.maxPerCountry = maxPerCountry;
    }
  }

  _selectBackends(count) {
    if (!this.placementPolicy) {
      if (this.backends.length < count) throw new Error('not enough backends');
      return this.backends.slice(0, count);
    }
    const groups = new Map();
    for (const backend of this.backends) {
      const country = backend.jurisdiction ?? 'XX';
      if (!groups.has(country)) groups.set(country, []);
      groups.get(country).push(backend);
    }
    const countries = [...groups.keys()].sort();
    const cursors = new Map(countries.map((country) => [country, 0]));
    const counts = new Map();
    const selected = [];
    while (selected.length < count) {
      let progressed = false;
      for (const country of countries) {
        if (selected.length >= count) break;
        const list = groups.get(country);
        const cursor = cursors.get(country);
        if (cursor >= list.length) continue;
        if ((counts.get(country) ?? 0) >= this.maxPerCountry) continue;
        selected.push(list[cursor]);
        cursors.set(country, cursor + 1);
        counts.set(country, (counts.get(country) ?? 0) + 1);
        progressed = true;
      }
      if (!progressed) break;
    }
    if (selected.length < count) {
      throw new Error(`not enough backends under jurisdiction policy: ${selected.length}/${count}`);
    }
    if (counts.size < this.minCountries) {
      throw new Error(`need ${this.minCountries} jurisdictions, got ${counts.size}`);
    }
    return selected;
  }

  _nextBackend(usedBackends, countryCounts) {
    const candidates = this.backends.filter((backend) => !usedBackends.has(backend.name));
    if (!this.placementPolicy) return candidates[0] ?? null;
    const eligible = candidates
      .filter((backend) => (countryCounts.get(backend.jurisdiction ?? 'XX') ?? 0) < this.maxPerCountry)
      .sort((left, right) => {
        const leftCountry = left.jurisdiction ?? 'XX';
        const rightCountry = right.jurisdiction ?? 'XX';
        const difference =
          (countryCounts.get(leftCountry) ?? 0) - (countryCounts.get(rightCountry) ?? 0);
        return difference !== 0 ? difference : left.name.localeCompare(right.name);
      });
    return eligible[0] ?? null;
  }

  backend(name) {
    const backend = this.backends.find((candidate) => candidate.name === name);
    if (!backend) throw new Error(`unknown backend: ${name}`);
    return backend;
  }

  async put(bytes) {
    const contentHash = hex(hashBytes(bytes));
    const encoded = encode(bytes, this.dataShards, this.parityShards);
    const shardHashes = encoded.shards.map((shard) => hex(hashBytes(shard)));
    const shardRoots = encoded.shards.map((shard) => buildMerkleTree(shard, this.chunkSize).root);
    const shardChunkCounts = encoded.shards.map((shard) => chunkBytes(shard, this.chunkSize).length);
    const shardsRoot = buildMerkleTree(
      new Uint8Array(Buffer.concat(shardRoots.map((root) => Buffer.from(unhex(root))))),
      32,
    ).root;

    const placements = [];
    const errors = [];
    const targets = this._selectBackends(this.shardCount);
    for (let index = 0; index < this.shardCount; index += 1) {
      const backend = targets[index];
      try {
        const locator = await backend.putShard(contentHash, index, encoded.shards[index]);
        placements.push({
          index,
          backend: backend.name,
          jurisdiction: backend.jurisdiction ?? null,
          locator,
        });
      } catch (error) {
        errors.push({ index, backend: backend.name, error: error.message });
      }
    }
    if (placements.length < this.dataShards) {
      throw new Error(`stored ${placements.length}/${this.dataShards} required shards: ${JSON.stringify(errors)}`);
    }

    return {
      content_hash: contentHash,
      size: bytes.length,
      shard_size: encoded.shardSize,
      data_shards: this.dataShards,
      parity_shards: this.parityShards,
      chunk_size: this.chunkSize,
      shard_hashes: shardHashes,
      shard_roots: shardRoots,
      shard_chunk_counts: shardChunkCounts,
      shards_root: shardsRoot,
      placements,
      write_errors: errors,
    };
  }

  async fetch(manifest) {
    const errors = [];
    const available = [];
    for (const placement of manifest.placements ?? []) {
      if (available.length >= manifest.data_shards) break;
      try {
        const shard = await this.backend(placement.backend).getShard(placement.locator);
        if (hex(hashBytes(shard)) !== manifest.shard_hashes[placement.index]) {
          errors.push({ index: placement.index, backend: placement.backend, error: 'shard hash mismatch' });
          continue;
        }
        available.push({ index: placement.index, shard });
      } catch (error) {
        errors.push({ index: placement.index, backend: placement.backend, error: error.message });
      }
    }
    if (available.length < manifest.data_shards) {
      throw new Error(
        `insufficient shards: ${available.length}/${manifest.data_shards}: ${JSON.stringify(errors)}`,
      );
    }
    const bytes = decodeShards(
      available.map((entry) => entry.shard),
      available.map((entry) => entry.index),
      manifest.data_shards,
      manifest.parity_shards,
      manifest.shard_size,
      manifest.size,
    );
    if (hex(hashBytes(bytes)) !== manifest.content_hash) {
      throw new Error('content hash mismatch after erasure decode');
    }
    return {
      bytes,
      shards: available.length,
      indices: available.map((entry) => entry.index),
    };
  }

  async audit(manifest) {
    const results = [];
    for (const placement of manifest.placements ?? []) {
      const backend = this.backend(placement.backend);
      const chunkCount = manifest.shard_chunk_counts[placement.index];
      const indices = challengeIndices(chunkCount, Math.min(this.sampleChunks, chunkCount));
      const startedAt = Date.now();
      try {
        const response = await backend.challengeShard(placement.locator, indices, manifest.chunk_size);
        const root = manifest.shard_roots[placement.index];
        const ok =
          response.merkle_root === root &&
          verifyChunkResponses(response.proofs, root, chunkCount);
        results.push({
          index: placement.index,
          backend: backend.name,
          mode: 'merkle-por',
          ok,
          ms: Date.now() - startedAt,
        });
      } catch (error) {
        results.push({
          index: placement.index,
          backend: backend.name,
          mode: 'merkle-por',
          ok: false,
          error: error.message,
          ms: Date.now() - startedAt,
        });
      }
    }
    const healthy = results.filter((result) => result.ok).length;
    return {
      content_hash: manifest.content_hash,
      healthy,
      total: this.shardCount,
      required: manifest.data_shards,
      readable: healthy >= manifest.data_shards,
      degraded: healthy < this.shardCount,
      results,
    };
  }

  async repair(manifest) {
    const audit = await this.audit(manifest);
    const failed = audit.results.filter((result) => !result.ok).map((result) => result.index);
    if (failed.length === 0) return manifest;

    const { bytes } = await this.fetch(manifest);
    const encoded = encode(bytes, manifest.data_shards, manifest.parity_shards);
    for (let index = 0; index < this.shardCount; index += 1) {
      if (hex(hashBytes(encoded.shards[index])) !== manifest.shard_hashes[index]) {
        throw new Error(`regenerated shard ${index} does not match manifest`);
      }
    }

    const placements = (manifest.placements ?? []).filter((placement) => !failed.includes(placement.index));
    const usedBackends = new Set(placements.map((placement) => placement.backend));
    const countryCounts = new Map();
    for (const placement of placements) {
      const backend = this.backends.find((candidate) => candidate.name === placement.backend);
      const country = placement.jurisdiction ?? backend?.jurisdiction ?? 'XX';
      countryCounts.set(country, (countryCounts.get(country) ?? 0) + 1);
    }
    let repaired = 0;

    for (const index of failed) {
      for (;;) {
        const backend = this._nextBackend(usedBackends, countryCounts);
        if (!backend) break;
        try {
          const locator = await backend.putShard(manifest.content_hash, index, encoded.shards[index]);
          const country = backend.jurisdiction ?? 'XX';
          placements.push({
            index,
            backend: backend.name,
            jurisdiction: backend.jurisdiction ?? null,
            locator,
          });
          usedBackends.add(backend.name);
          countryCounts.set(country, (countryCounts.get(country) ?? 0) + 1);
          repaired += 1;
          break;
        } catch {
          usedBackends.add(backend.name);
        }
      }
    }

    if (placements.length < manifest.data_shards) {
      throw new Error(`repair failed: only ${placements.length}/${manifest.data_shards} shards`);
    }
    placements.sort((left, right) => left.index - right.index);
    return {
      ...manifest,
      placements,
      repair: { repaired, remaining: failed.length - repaired },
    };
  }
}

export class StorageCluster {
  constructor({ backends, replicas = 3, chunkSize = DEFAULT_CHUNK_SIZE, sample = 3 }) {
    if (!Array.isArray(backends) || backends.length === 0) throw new Error('backends required');
    const names = new Set(backends.map((backend) => backend.name));
    if (names.size !== backends.length) throw new Error('backend names must be unique');
    this.backends = backends;
    this.replicas = Math.max(1, Math.min(replicas, backends.length));
    this.chunkSize = chunkSize;
    this.sample = sample;
  }

  backend(name) {
    const backend = this.backends.find((candidate) => candidate.name === name);
    if (!backend) throw new Error(`unknown backend: ${name}`);
    return backend;
  }

  async put(bytes) {
    const contentHash = hex(hashBytes(bytes));
    const tree = buildMerkleTree(bytes, this.chunkSize);
    const replicas = [];
    const errors = [];
    for (const backend of this.backends) {
      if (replicas.length >= this.replicas) break;
      try {
        const locator = await backend.put(contentHash, bytes);
        replicas.push({ backend: backend.name, locator });
      } catch (error) {
        errors.push({ backend: backend.name, error: error.message });
      }
    }
    if (replicas.length < this.replicas) {
      throw new Error(`stored ${replicas.length}/${this.replicas} replicas: ${JSON.stringify(errors)}`);
    }
    return {
      content_hash: contentHash,
      size: bytes.length,
      chunk_size: this.chunkSize,
      chunk_count: tree.chunkCount,
      merkle_root: tree.root,
      replicas,
    };
  }

  _verifyDescriptor(descriptor, bytes) {
    if (bytes.length !== descriptor.size) return false;
    if (hex(hashBytes(bytes)) !== descriptor.content_hash) return false;
    const tree = buildMerkleTree(bytes, descriptor.chunk_size);
    return tree.root === descriptor.merkle_root && tree.chunkCount === descriptor.chunk_count;
  }

  async fetch(descriptor) {
    const errors = [];
    for (const replica of descriptor.replicas ?? []) {
      try {
        const bytes = await this.backend(replica.backend).get(replica.locator);
        if (!this._verifyDescriptor(descriptor, bytes)) {
          errors.push({ backend: replica.backend, error: 'replica content mismatch' });
          continue;
        }
        return { bytes, backend: replica.backend };
      } catch (error) {
        errors.push({ backend: replica.backend, error: error.message });
      }
    }
    throw new Error(`no valid replica: ${JSON.stringify(errors)}`);
  }

  async audit(descriptor, options = {}) {
    const sample = options.sample ?? this.sample;
    const indices = challengeIndices(descriptor.chunk_count, sample);
    const results = [];
    for (const replica of descriptor.replicas ?? []) {
      const backend = this.backend(replica.backend);
      const mode = backend.supportsPor ? 'merkle-por' : 'full-download';
      const startedAt = Date.now();
      try {
        if (backend.supportsPor) {
          const response = await backend.challenge(replica.locator, indices, descriptor.chunk_size);
          results.push({
            backend: backend.name,
            mode,
            ok: verifyChunkResponses(response.proofs, descriptor.merkle_root, descriptor.chunk_count),
            ms: Date.now() - startedAt,
          });
        } else {
          const bytes = await backend.get(replica.locator);
          results.push({
            backend: backend.name,
            mode,
            ok: this._verifyDescriptor(descriptor, bytes),
            ms: Date.now() - startedAt,
          });
        }
      } catch (error) {
        results.push({ backend: backend.name, mode, ok: false, error: error.message, ms: Date.now() - startedAt });
      }
    }
    const healthy = results.filter((result) => result.ok).length;
    return {
      content_hash: descriptor.content_hash,
      indices,
      required: this.replicas,
      healthy,
      degraded: healthy < this.replicas,
      results,
    };
  }

  async repair(descriptor) {
    const audit = await this.audit(descriptor, { sample: Math.min(2, descriptor.chunk_count) });
    const failed = new Set(audit.results.filter((result) => !result.ok).map((result) => result.backend));
    const replicas = (descriptor.replicas ?? []).filter((replica) => !failed.has(replica.backend));
    const { bytes } = await this.fetch(descriptor);
    for (const backend of this.backends) {
      if (replicas.length >= this.replicas) break;
      if (replicas.some((replica) => replica.backend === backend.name)) continue;
      try {
        const locator = await backend.put(descriptor.content_hash, bytes);
        replicas.push({ backend: backend.name, locator });
      } catch {
        // 该后端仍不可用，继续尝试下一个。
      }
    }
    if (replicas.length < this.replicas) {
      throw new Error(`repair failed: ${replicas.length}/${this.replicas} replicas`);
    }
    return { ...descriptor, replicas };
  }
}

export class EncryptedStorage {
  constructor(cluster) {
    this.cluster = cluster;
  }

  async put(plaintext, ownerKemPublicKey) {
    const contentKey = random(32);
    const box = encrypt(contentKey, plaintext);
    const stored = await this.cluster.put(unhex(box.ciphertext));
    return {
      ...stored,
      cipher: box.cipher,
      nonce: box.nonce,
      key_wrap: kemWrap(ownerKemPublicKey, contentKey),
    };
  }

  async get(manifest, ownerKemSecretKey) {
    const { bytes } = await this.cluster.fetch(manifest);
    const contentKey = kemUnwrap(ownerKemSecretKey, manifest.key_wrap);
    return decrypt(contentKey, { nonce: manifest.nonce, ciphertext: hex(bytes) });
  }
}
