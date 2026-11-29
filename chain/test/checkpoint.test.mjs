import test from 'node:test';
import assert from 'node:assert/strict';
import { createValidator } from '../src/identity.mjs';
import {
  createCheckpointCertificate,
  verifyCheckpointCertificate,
  checkpointHash,
  CheckpointArchive,
} from '../src/checkpoint.mjs';

const chainId = '01-genesis-0';

test('checkpoint certificates need a 2/3+ threshold and reject tampering', () => {
  const validators = Array.from({ length: 4 }, () => createValidator());
  const certificate = createCheckpointCertificate({
    chainId,
    height: 42,
    blockHash: 'a'.repeat(64),
    validators,
  });
  assert.equal(certificate.threshold, 3);
  assert.equal(verifyCheckpointCertificate(certificate, validators), true);

  const weak = createCheckpointCertificate({
    chainId,
    height: 42,
    blockHash: 'a'.repeat(64),
    validators: validators.slice(0, 2),
    threshold: 2,
  });
  assert.equal(verifyCheckpointCertificate(weak, validators, 3), false);

  const tampered = { ...certificate, block_hash: 'b'.repeat(64) };
  assert.equal(verifyCheckpointCertificate(tampered, validators), false);
  assert.match(checkpointHash(certificate), /^[0-9a-f]{64}$/);
});

test('archive rejects conflicting checkpoints at the same height', () => {
  const validators = Array.from({ length: 4 }, () => createValidator());
  const archive = new CheckpointArchive({ validators });

  const first = createCheckpointCertificate({
    chainId,
    height: 10,
    blockHash: 'c'.repeat(64),
    validators,
  });
  archive.add(first);
  assert.equal(archive.head().height, 10);

  const conflicting = createCheckpointCertificate({
    chainId,
    height: 10,
    blockHash: 'd'.repeat(64),
    validators,
  });
  assert.throws(() => archive.add(conflicting), /conflicting checkpoint/);
  assert.equal(archive.history().length, 1);
});
