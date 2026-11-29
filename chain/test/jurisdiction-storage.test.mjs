import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  HttpStorageServer,
  HttpStorageClient,
  ErasureStorageCluster,
  EncryptedStorage,
} from '../src/storage.mjs';
import { createIdentity } from '../src/identity.mjs';

const COUNTRIES = ['SG', 'CH', 'JP', 'DE', 'US'];

function distribution(manifest) {
  const counts = {};
  for (const placement of manifest.placements ?? []) {
    const country = placement.jurisdiction ?? 'XX';
    counts[country] = (counts[country] ?? 0) + 1;
  }
  return counts;
}

test('16 shards span 5 jurisdictions within per-country limit and repair preserves it', async () => {
  const root = mkdtempSync(join(tmpdir(), '01jurisdiction-'));
  const servers = [];
  const clients = [];
  try {
    for (let i = 0; i < 22; i += 1) {
      const server = await new HttpStorageServer({ dir: join(root, `node-${i}`), port: 0 }).start();
      servers.push(server);
      clients.push(
        new HttpStorageClient(server.url, { jurisdiction: COUNTRIES[i % COUNTRIES.length] }),
      );
    }

    const cluster = new ErasureStorageCluster({
      backends: clients,
      dataShards: 10,
      parityShards: 6,
      chunkSize: 4096,
      placementPolicy: { minCountries: 5, maxPerCountry: 4 },
    });
    const store = new EncryptedStorage(cluster);
    const alice = createIdentity();
    const plaintext = new TextEncoder().encode('01 链按司法辖区放置分片测试。'.repeat(800));
    const manifest = await store.put(plaintext, alice.kemPublicKey);

    const before = distribution(manifest);
    assert.equal(manifest.placements.length, 16);
    assert.ok(Object.keys(before).length >= 5, JSON.stringify(before));
    assert.ok(Object.values(before).every((count) => count <= 4), JSON.stringify(before));

    const stopped = manifest.placements.slice(0, 6);
    for (const placement of stopped) {
      const index = clients.findIndex((client) => client.name === placement.backend);
      await servers[index].stop();
    }

    const degraded = await cluster.audit(manifest);
    assert.equal(degraded.healthy, 10);
    assert.equal(degraded.readable, true);
    const degradedData = await store.get(manifest, alice.kemSecretKey);
    assert.equal(Buffer.from(degradedData).equals(Buffer.from(plaintext)), true);

    const repaired = await cluster.repair(manifest);
    const after = distribution(repaired);
    assert.equal(repaired.repair.repaired, 6);
    assert.equal(repaired.repair.remaining, 0);
    assert.ok(Object.keys(after).length >= 5, JSON.stringify(after));
    assert.ok(Object.values(after).every((count) => count <= 4), JSON.stringify(after));

    const afterData = await store.get(repaired, alice.kemSecretKey);
    assert.equal(Buffer.from(afterData).equals(Buffer.from(plaintext)), true);
  } finally {
    await Promise.all(servers.map((server) => server.stop()));
  }
});

test('jurisdiction policy rejects clusters that cannot satisfy it', () => {
  const clients = Array.from(
    { length: 16 },
    (_, i) =>
      new HttpStorageClient(`http://127.0.0.1:${9000 + i}`, {
        jurisdiction: ['SG', 'CH', 'JP'][i % 3],
      }),
  );
  assert.throws(
    () =>
      new ErasureStorageCluster({
        backends: clients,
        dataShards: 10,
        parityShards: 6,
        placementPolicy: { minCountries: 5, maxPerCountry: 6 },
      }),
    /jurisdictions/,
  );
});
