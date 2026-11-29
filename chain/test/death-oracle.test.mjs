import test from 'node:test';
import assert from 'node:assert/strict';
import { createIdentity } from '../src/identity.mjs';
import { hashHex } from '../src/crypto.mjs';
import {
  createDeathOracle,
  createDeathAttestation,
  buildDeathProof,
  verifyDeathProof,
  deathProofHash,
} from '../src/death-oracle.mjs';

const chainId = '01-genesis-0';
const eventTime = '2026-11-28T00:00:00.000Z';

test('two oracles in two countries produce a verifiable death proof', () => {
  const oracles = [
    createDeathOracle({ jurisdiction: 'SG' }),
    createDeathOracle({ jurisdiction: 'JP' }),
    createDeathOracle({ jurisdiction: 'CH' }),
  ];
  const alice = createIdentity();
  const evidenceHash = hashHex({ certificate: 'death-certificate-123' });
  const attestations = oracles.slice(0, 2).map((oracle) =>
    createDeathAttestation({
      oracle,
      chainId,
      identity: alice.id,
      evidenceHash,
      eventTime,
    }),
  );

  const { proof, proof_hash } = buildDeathProof({
    chainId,
    identity: alice.id,
    evidenceHash,
    eventTime,
    attestations,
    oracles,
  });
  assert.equal(verifyDeathProof(proof, oracles), true);
  assert.equal(verifyDeathProof(proof, oracles, { threshold: 3 }), false);
  assert.equal(deathProofHash(proof), proof_hash);

  const tampered = { ...proof, evidence_hash: hashHex({ certificate: 'other' }) };
  assert.equal(verifyDeathProof(tampered, oracles), false);
});

test('duplicate oracles and single-country proofs are rejected', () => {
  const oracles = [
    createDeathOracle({ jurisdiction: 'SG' }),
    createDeathOracle({ jurisdiction: 'SG' }),
  ];
  const alice = createIdentity();
  const evidenceHash = hashHex({ certificate: 'death-certificate-456' });
  const attestations = oracles.map((oracle) =>
    createDeathAttestation({
      oracle,
      chainId,
      identity: alice.id,
      evidenceHash,
      eventTime,
    }),
  );

  assert.throws(
    () =>
      buildDeathProof({
        chainId,
        identity: alice.id,
        evidenceHash,
        eventTime,
        attestations: [attestations[0], attestations[0]],
        oracles,
      }),
    /duplicate attestation/,
  );

  assert.throws(
    () =>
      buildDeathProof({
        chainId,
        identity: alice.id,
        evidenceHash,
        eventTime,
        attestations,
        oracles,
        minJurisdictions: 2,
      }),
    /jurisdictions/,
  );
});
