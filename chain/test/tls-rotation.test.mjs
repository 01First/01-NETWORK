import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { X509Certificate } from 'node:crypto';
import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { HttpStorageServer, HttpStorageClient } from '../src/storage.mjs';

function selfSigned(dir, name) {
  const key = join(dir, `${name}.key`);
  const cert = join(dir, `${name}.crt`);
  execFileSync('openssl', [
    'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
    '-keyout', key, '-out', cert, '-days', '1',
    '-subj', `/CN=${name}`,
  ], { stdio: 'ignore' });
  return { key, cert, fingerprint: new X509Certificate(readFileSync(cert)).fingerprint256 };
}

function certificateAuthority(dir) {
  const key = join(dir, 'ca.key');
  const cert = join(dir, 'ca.crt');
  execFileSync('openssl', [
    'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
    '-keyout', key, '-out', cert, '-days', '1',
    '-subj', '/CN=01-test-ca',
  ], { stdio: 'ignore' });
  return { key, cert };
}

function clientCertificate(dir, ca) {
  const key = join(dir, 'client.key');
  const csr = join(dir, 'client.csr');
  const cert = join(dir, 'client.crt');
  execFileSync('openssl', [
    'req', '-newkey', 'rsa:2048', '-nodes',
    '-keyout', key, '-out', csr,
    '-subj', '/CN=01-storage-client',
  ], { stdio: 'ignore' });
  execFileSync('openssl', [
    'x509', '-req', '-in', csr,
    '-CA', ca.cert, '-CAkey', ca.key, '-CAcreateserial',
    '-out', cert, '-days', '1',
  ], { stdio: 'ignore' });
  return { key, cert };
}

test('certificate rotation works while clients pin old and new fingerprints', async () => {
  const root = mkdtempSync(join(tmpdir(), '01rotate-'));
  const first = selfSigned(root, 'node-a');
  const second = selfSigned(root, 'node-b');
  const server = await new HttpStorageServer({
    dir: join(root, 'data'),
    port: 0,
    tls: { key: first.key, cert: first.cert },
  }).start();

  try {
    const client = new HttpStorageClient(server.url, {
      tlsFingerprints: [first.fingerprint, second.fingerprint],
    });
    assert.equal(await client.health(), true);

    const rotatedAt = server.rotateTls({ key: second.key, cert: second.cert });
    assert.match(rotatedAt, /^\d{4}-\d{2}-\d{2}T/);
    assert.equal(await client.health(), true);

    const oldOnly = new HttpStorageClient(server.url, { tlsFingerprint: first.fingerprint });
    await assert.rejects(() => oldOnly.health(), /fingerprint/i);

    const newOnly = new HttpStorageClient(server.url, { tlsFingerprint: second.fingerprint });
    assert.equal(await newOnly.health(), true);
  } finally {
    await server.stop();
  }
});

test('mTLS storage node requires a client certificate signed by its CA', async () => {
  const root = mkdtempSync(join(tmpdir(), '01mtls-'));
  const ca = certificateAuthority(root);
  const serverCert = selfSigned(root, 'mtls-server');
  const clientCert = clientCertificate(root, ca);

  const server = await new HttpStorageServer({
    dir: join(root, 'data'),
    port: 0,
    tls: {
      key: serverCert.key,
      cert: serverCert.cert,
      ca: ca.cert,
      requestCert: true,
      rejectUnauthorized: true,
    },
  }).start();

  try {
    const authenticated = new HttpStorageClient(server.url, {
      tlsFingerprint: serverCert.fingerprint,
      clientCert: readFileSync(clientCert.cert),
      clientKey: readFileSync(clientCert.key),
    });
    assert.equal(await authenticated.health(), true);

    const anonymous = new HttpStorageClient(server.url, {
      tlsFingerprint: serverCert.fingerprint,
    });
    await assert.rejects(() => anonymous.health());
  } finally {
    await server.stop();
  }

  assert.throws(
    () => new HttpStorageClient('https://127.0.0.1:1', { clientCert: 'cert-only' }),
    /clientCert and clientKey/,
  );
});
