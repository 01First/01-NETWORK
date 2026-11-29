import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { HttpStorageServer, HttpStorageClient } from '../src/storage.mjs';
import { keygen, hashBytes, hex } from '../src/crypto.mjs';

test('write allowlist rejects anonymous and non-allowlisted writers', async () => {
  const root = mkdtempSync(join(tmpdir(), '01write-'));
  const writer = keygen(1);
  const outsider = keygen(1);
  const server = await new HttpStorageServer({
    dir: join(root, 'data'),
    port: 0,
    writeAllowlist: [{ alg: writer.alg, publicKey: writer.publicKey }],
  }).start();

  try {
    const bytes = new TextEncoder().encode('authorized write');
    const contentHash = hex(hashBytes(bytes));

    const anonymous = new HttpStorageClient(server.url);
    await assert.rejects(() => anonymous.put(contentHash, bytes), /403/);
    await assert.rejects(() => anonymous.putShard(contentHash, 0, bytes), /403/);

    const intruder = new HttpStorageClient(server.url, { writer: outsider });
    await assert.rejects(() => intruder.put(contentHash, bytes), /403/);

    const allowed = new HttpStorageClient(server.url, { writer });
    assert.equal(await allowed.put(contentHash, bytes), contentHash);
    assert.equal(Buffer.from(await allowed.get(contentHash)).equals(Buffer.from(bytes)), true);

    const shard = new TextEncoder().encode('shard zero');
    assert.equal(await allowed.putShard(contentHash, 0, shard), `${contentHash}.0`);
    assert.equal(Buffer.from(await allowed.getShard(`${contentHash}.0`)).equals(Buffer.from(shard)), true);
  } finally {
    await server.stop();
  }
});

test('server without allowlist stays open for local devnet', async () => {
  const root = mkdtempSync(join(tmpdir(), '01write-open-'));
  const server = await new HttpStorageServer({ dir: join(root, 'data'), port: 0 }).start();
  try {
    const bytes = new TextEncoder().encode('open devnet write');
    const contentHash = hex(hashBytes(bytes));
    const client = new HttpStorageClient(server.url);
    assert.equal(await client.put(contentHash, bytes), contentHash);
  } finally {
    await server.stop();
  }
});

test('invalid write allowlist is rejected at construction', async () => {
  const root = mkdtempSync(join(tmpdir(), '01write-invalid-'));
  assert.throws(
    () => new HttpStorageServer({ dir: join(root, 'a'), writeAllowlist: [] }),
    /writeAllowlist/,
  );
  assert.throws(
    () => new HttpStorageServer({ dir: join(root, 'b'), writeAllowlist: [{ alg: 9, publicKey: 'x' }] }),
    /allowlist/,
  );
});
