import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { encode, decodeShards } from '../src/erasure.mjs';
import {
  HttpStorageServer,
  HttpStorageClient,
  ErasureStorageCluster,
  EncryptedStorage,
} from '../src/storage.mjs';
import { createIdentity } from '../src/identity.mjs';

test('reed-solomon recovers from any k of n shards', () => {
  const k = 10;
  const m = 6;
  const bytes = Uint8Array.from({ length: 12000 }, (_, index) => (index * 37 + 11) % 256);
  const { shardSize, shards } = encode(bytes, k, m);
  assert.equal(shards.length, k + m);

  const subsets = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 3, 5, 7, 9, 11, 13, 14, 15, 0],
    [2, 4, 6, 8, 10, 12, 14, 15, 0, 1],
  ];
  for (const indices of subsets) {
    const recovered = decodeShards(
      indices.map((index) => shards[index]),
      indices,
      k,
      m,
      shardSize,
      bytes.length,
    );
    assert.equal(Buffer.from(recovered).equals(Buffer.from(bytes)), true, `subset ${indices}`);
  }

  assert.throws(
    () =>
      decodeShards(
        shards.slice(0, k - 1),
        [0, 1, 2, 3, 4, 5, 6, 7, 8],
        k,
        m,
        shardSize,
        bytes.length,
      ),
    /need 10 shards/,
  );
});

test('erasure cluster loses 6 of 16 shards, still decrypts, then repairs to full redundancy', async () => {
  const root = mkdtempSync(join(tmpdir(), '01erasure-'));
  const servers = [];
  const clients = [];
  try {
    for (let i = 0; i < 22; i += 1) {
      const server = await new HttpStorageServer({ dir: join(root, `node-${i}`), port: 0 }).start();
      servers.push(server);
      clients.push(new HttpStorageClient(server.url));
    }

    const cluster = new ErasureStorageCluster({
      backends: clients,
      dataShards: 10,
      parityShards: 6,
      chunkSize: 4096,
    });
    const store = new EncryptedStorage(cluster);
    const alice = createIdentity();
    const plaintext = new TextEncoder().encode('01 链纠删码存储测试。'.repeat(2000));
    const manifest = await store.put(plaintext, alice.kemPublicKey);

    assert.equal(manifest.placements.length, 16);
    assert.match(manifest.shards_root, /^[0-9a-f]{64}$/);
    assert.equal(manifest.shard_roots.length, 16);

    const recovered = await store.get(manifest, alice.kemSecretKey);
    assert.equal(Buffer.from(recovered).equals(Buffer.from(plaintext)), true);

    const before = await cluster.audit(manifest);
    assert.equal(before.healthy, 16);
    assert.equal(before.readable, true);
    assert.equal(before.degraded, false);

    const stopped = manifest.placements.slice(0, 6);
    for (const placement of stopped) {
      const index = clients.findIndex((client) => client.name === placement.backend);
      await servers[index].stop();
    }

    const degraded = await cluster.audit(manifest);
    assert.equal(degraded.healthy, 10);
    assert.equal(degraded.readable, true);
    assert.equal(degraded.degraded, true);

    const stillReadable = await store.get(manifest, alice.kemSecretKey);
    assert.equal(Buffer.from(stillReadable).equals(Buffer.from(plaintext)), true);

    const repaired = await cluster.repair(manifest);
    assert.equal(repaired.repair.repaired, 6);
    assert.equal(repaired.repair.remaining, 0);
    assert.equal(repaired.placements.length, 16);

    const afterRepair = await cluster.audit(repaired);
    assert.equal(afterRepair.healthy, 16);
    assert.equal(afterRepair.readable, true);
    assert.equal(afterRepair.degraded, false);

    const afterRepairData = await store.get(repaired, alice.kemSecretKey);
    assert.equal(Buffer.from(afterRepairData).equals(Buffer.from(plaintext)), true);
  } finally {
    await Promise.all(servers.map((server) => server.stop()));
  }
});
