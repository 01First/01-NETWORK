import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { X509Certificate } from 'node:crypto';
import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  HttpStorageServer,
  HttpStorageClient,
  createStorageNodeIdentity,
  loadOrCreateStorageNodeIdentity,
} from '../src/storage.mjs';
import { hashBytes, hex } from '../src/crypto.mjs';

test('storage node identity persists and derives a stable node id', () => {
  const dir = mkdtempSync(join(tmpdir(), '01nodeid-'));
  const path = join(dir, 'node-key.json');
  const first = loadOrCreateStorageNodeIdentity(path);
  const second = loadOrCreateStorageNodeIdentity(path);
  assert.equal(first.nodeId, second.nodeId);
  assert.equal(first.publicKey, second.publicKey);
  assert.match(first.nodeId, /^01sto1/);
});

test('https storage node pins certificate and signs receipts and PoR responses', async () => {
  const root = mkdtempSync(join(tmpdir(), '01tls-'));
  const keyPath = join(root, 'node.key');
  const certPath = join(root, 'node.crt');
  execFileSync('openssl', [
    'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
    '-keyout', keyPath, '-out', certPath, '-days', '1',
    '-subj', '/CN=01-storage-node',
  ], { stdio: 'ignore' });

  const fingerprint = new X509Certificate(readFileSync(certPath)).fingerprint256;
  const identity = createStorageNodeIdentity();
  const server = await new HttpStorageServer({
    dir: join(root, 'data'),
    port: 0,
    tls: { key: keyPath, cert: certPath },
    identity,
  }).start();

  try {
    const client = new HttpStorageClient(server.url, {
      nodeId: identity.nodeId,
      publicKey: identity.publicKey,
      tlsFingerprint: fingerprint,
    });

    const bytes = new TextEncoder().encode('01 chain TLS storage node');
    const contentHash = hex(hashBytes(bytes));
    assert.equal(await client.put(contentHash, bytes), contentHash);
    const fetched = await client.get(contentHash);
    assert.equal(Buffer.from(fetched).equals(Buffer.from(bytes)), true);
    assert.equal(await client.health(), true);

    const proof = await client.challenge(contentHash, [0], 4096);
    assert.match(proof.merkle_root, /^[0-9a-f]{64}$/);
    assert.equal(proof.node_id, identity.nodeId);

    const wrongPin = new HttpStorageClient(server.url, {
      tlsFingerprint: '00'.repeat(32),
    });
    await assert.rejects(() => wrongPin.health(), /fingerprint/i);

    const impostor = createStorageNodeIdentity();
    const wrongNode = new HttpStorageClient(server.url, {
      nodeId: identity.nodeId,
      publicKey: impostor.publicKey,
      tlsFingerprint: fingerprint,
    });
    await assert.rejects(
      () => wrongNode.put(contentHash, bytes),
      /receipt/i,
    );
  } finally {
    await server.stop();
  }
});
