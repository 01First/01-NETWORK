import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  buildMerkleTree,
  challengeIndices,
  proveChunks,
  verifyChunkResponses,
} from '../src/por.mjs';
import {
  HttpStorageServer,
  HttpStorageClient,
  StorageCluster,
  EncryptedStorage,
} from '../src/storage.mjs';
import { createIdentity } from '../src/identity.mjs';
import { hex } from '../src/crypto.mjs';

test('merkle PoR accepts valid proofs and rejects tampered chunks or paths', () => {
  const bytes = new Uint8Array(10000).map((_, index) => (index * 31) % 256);
  const tree = buildMerkleTree(bytes, 4096);
  assert.equal(tree.chunkCount, 3);

  const indices = challengeIndices(tree.chunkCount, 2);
  assert.equal(indices.length, 2);
  const response = proveChunks(bytes, 4096, indices);
  assert.equal(verifyChunkResponses(response.proofs, tree.root, tree.chunkCount), true);

  const tamperedChunk = structuredClone(response);
  const chunk = Uint8Array.from(Buffer.from(tamperedChunk.proofs[0].chunk, 'hex'));
  chunk[0] ^= 0xff;
  tamperedChunk.proofs[0].chunk = hex(chunk);
  assert.equal(verifyChunkResponses(tamperedChunk.proofs, tree.root, tree.chunkCount), false);

  const tamperedPath = structuredClone(response);
  tamperedPath.proofs[0].path[0].hash = '00'.repeat(32);
  assert.equal(verifyChunkResponses(tamperedPath.proofs, tree.root, tree.chunkCount), false);
});

test('cluster keeps 3 replicas, survives a node loss and repairs to full redundancy', async () => {
  const root = mkdtempSync(join(tmpdir(), '01storage-'));
  const servers = [];
  const clients = [];
  try {
    for (let i = 0; i < 4; i += 1) {
      const server = await new HttpStorageServer({ dir: join(root, `node-${i}`), port: 0 }).start();
      servers.push(server);
      clients.push(new HttpStorageClient(server.url));
    }

    const cluster = new StorageCluster({ backends: clients, replicas: 3, sample: 2 });
    const store = new EncryptedStorage(cluster);
    const alice = createIdentity();
    const plaintext = new TextEncoder().encode('永久记录，仅密文落盘。'.repeat(50));
    const manifest = await store.put(plaintext, alice.kemPublicKey);

    assert.equal(manifest.replicas.length, 3);
    assert.match(manifest.content_hash, /^[0-9a-f]{64}$/);
    assert.match(manifest.merkle_root, /^[0-9a-f]{64}$/);
    const recovered = await store.get(manifest, alice.kemSecretKey);
    assert.equal(Buffer.from(recovered).equals(Buffer.from(plaintext)), true);

    const audit = await cluster.audit(manifest);
    assert.equal(audit.healthy, 3);
    assert.equal(audit.degraded, false);

    const stoppedBackend = manifest.replicas[0].backend;
    const stoppedIndex = clients.findIndex((client) => client.name === stoppedBackend);
    await servers[stoppedIndex].stop();

    const degraded = await cluster.audit(manifest);
    assert.equal(degraded.healthy, 2);
    assert.equal(degraded.degraded, true);

    const stillReadable = await store.get(manifest, alice.kemSecretKey);
    assert.equal(Buffer.from(stillReadable).equals(Buffer.from(plaintext)), true);

    const repaired = await cluster.repair(manifest);
    assert.equal(repaired.replicas.length, 3);
    assert.equal(repaired.replicas.some((replica) => replica.backend === stoppedBackend), false);

    const afterRepair = await cluster.audit(repaired);
    assert.equal(afterRepair.healthy, 3);
    assert.equal(afterRepair.degraded, false);
  } finally {
    await Promise.all(servers.map((server) => server.stop()));
  }
});

