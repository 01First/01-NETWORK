import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { keygen, kemKeygen, identityId, validatorAddress, sign, verify, hex, random, hashHex } from '../src/crypto.mjs';
import { split, combine } from '../src/shamir.mjs';
import { createGenesis, genesisState, makeBlock, applyBlock, verifyChain } from '../src/chain.mjs';
import { verifyGenesis } from '../src/ceremony.mjs';
import { createIdentity, createValidator, registerEvent, ownerEvent, actorEvent, makeApproval } from '../src/identity.mjs';
import { BlobStore } from '../src/blobstore.mjs';

const CHAIN = '01-genesis-test';

function setup(params = {}) {
  const validator = createValidator(1);
  const genesis = createGenesis({
    chainId: CHAIN,
    timestamp: 1790000000,
    validators: [validator],
    params: { default_inactivity_seconds: 300, default_grace_seconds: 60, ...params },
  });
  let state = genesisState(genesis);
  const blocks = [];
  const commit = (events, timestamp) => {
    const block = makeBlock({ state, validator, events, timestamp });
    state = applyBlock(genesis, state, block);
    blocks.push(block);
    return block;
  };
  return { validator, genesis, get state() { return state; }, blocks, commit };
}

test('ML-DSA-65 sign and verify', () => {
  const kp = keygen(1);
  const msg = new TextEncoder().encode('01');
  const sig = sign(1, msg, kp.secretKey);
  assert.equal(verify(1, sig, msg, kp.publicKey), true);
  assert.equal(verify(1, sig, new TextEncoder().encode('02'), kp.publicKey), false);
});

test('identity id is deterministic and independent of key rotation', () => {
  const salt = hex(random(16));
  const a = keygen(1);
  const b = keygen(1);
  const id1 = identityId({ alg: 1, publicKey: a.publicKey, salt });
  const id2 = identityId({ alg: 1, publicKey: a.publicKey, salt });
  const id3 = identityId({ alg: 1, publicKey: b.publicKey, salt });
  assert.equal(id1, id2);
  assert.notEqual(id1, id3);
  assert.match(id1, /^01id1/);
  assert.equal(validatorAddress({ alg: 1, publicKey: a.publicKey }).startsWith('01val1'), true);
});

test('Shamir 3-of-5 roundtrip', () => {
  const secret = random(32);
  const shares = split(secret, 5, 3);
  assert.equal(shares.length, 5);
  const recovered = combine([shares[0], shares[2], shares[4]]);
  assert.deepEqual(Buffer.from(recovered), Buffer.from(secret));
});

test('encrypted blob roundtrip; wrong KEM key fails', () => {
  const dir = mkdtempSync(join(tmpdir(), '01blob-'));
  const store = new BlobStore(dir);
  const owner = createIdentity();
  const other = createIdentity();
  const manifest = store.put(Buffer.from('人生记录'), owner.kemPublicKey);
  assert.equal(Buffer.from(store.get(manifest, owner.kemSecretKey)).toString('utf8'), '人生记录');
  assert.throws(() => store.get(manifest, other.kemSecretKey));
  assert.equal(manifest.content_hash.length, 64);
});

test('register, record, inheritance claim, cancel, memorial', () => {
  const t = setup();
  const alice = createIdentity();
  const bob = createIdentity();
  const carol = createIdentity();
  const dave = createIdentity();

  t.commit([
    registerEvent(CHAIN, alice, 1000),
    registerEvent(CHAIN, bob, 1000),
    registerEvent(CHAIN, carol, 1000),
    registerEvent(CHAIN, dave, 1000),
  ], 1000);
  t.commit([ownerEvent(CHAIN, alice, 1, 'event.record', 1010, { content_hash: 'aa'.repeat(32) })], 1010);
  t.commit([ownerEvent(CHAIN, alice, 2, 'inheritance.configure', 1020, {
    heirs: [bob.id, carol.id, dave.id],
    threshold: 2,
    inactivity_seconds: 300,
    grace_seconds: 60,
  })], 1020);

  const deathProof = 'death-proof';
  const approvals = [makeApproval(CHAIN, bob, alice.id, deathProof), makeApproval(CHAIN, carol, alice.id, deathProof)];
  const claim = (ts) => actorEvent(CHAIN, bob, alice.id, 'inheritance.claim', ts, { death_proof_hash: deathProof, approvals });

  assert.throws(() => t.commit([claim(1100)], 1100), /inactivity/);
  t.commit([claim(1400)], 1400);
  assert.equal(t.state.identities.get(alice.id).status, 'claim_pending');

  t.commit([ownerEvent(CHAIN, alice, 3, 'heartbeat', 1410, {})], 1410);
  assert.equal(t.state.identities.get(alice.id).status, 'active');

  t.commit([claim(1800)], 1800);
  assert.throws(() => t.commit([actorEvent(CHAIN, bob, alice.id, 'memorial.enter', 1810, {})], 1810), /grace/);
  t.commit([actorEvent(CHAIN, bob, alice.id, 'memorial.enter', 1900, {})], 1900);
  assert.equal(t.state.identities.get(alice.id).status, 'memorial');
  assert.throws(() => t.commit([ownerEvent(CHAIN, alice, 4, 'heartbeat', 1910, {})], 1910), /memorial/);

  const verified = verifyChain(t.genesis, t.blocks);
  assert.deepEqual(verified.summary(), t.state.summary());
});

test('key rotation keeps 01 ID and invalidates old key', () => {
  const t = setup();
  const alice = createIdentity();
  t.commit([registerEvent(CHAIN, alice, 1000)], 1000);

  const newSign = keygen(1);
  const newKem = kemKeygen();
  t.commit([ownerEvent(CHAIN, alice, 1, 'key.rotate', 1010, {
    new_alg: 1,
    new_public_key: newSign.publicKey,
    new_kem_public_key: newKem.publicKey,
  })], 1010);

  const rotated = {
    ...alice,
    publicKey: newSign.publicKey,
    secretKey: newSign.secretKey,
    kemPublicKey: newKem.publicKey,
    kemSecretKey: newKem.secretKey,
  };
  assert.equal(rotated.id, alice.id);
  assert.throws(() => t.commit([ownerEvent(CHAIN, alice, 2, 'heartbeat', 1020, {})], 1020), /signature/);
  t.commit([ownerEvent(CHAIN, rotated, 2, 'heartbeat', 1030, {})], 1030);
  assert.equal(t.state.identities.get(alice.id).keyEpoch, 1);
});

test('tampered event or block is rejected', () => {
  const t = setup();
  const alice = createIdentity();
  const block = makeBlock({ state: t.state, validator: t.validator, events: [registerEvent(CHAIN, alice, 1000)], timestamp: 1000 });
  const tampered = structuredClone(block);
  tampered.events[0].payload.salt = 'ff'.repeat(16);
  assert.throws(() => applyBlock(t.genesis, t.state, tampered), /signature|does not match/);

  const badProposer = structuredClone(block);
  badProposer.proposer = createIdentity().id;
  assert.throws(() => applyBlock(t.genesis, t.state, badProposer), /unknown proposer/);
});

test('genesis hash is deterministic', () => {
  const v = createValidator(1);
  const a = createGenesis({ chainId: CHAIN, timestamp: 1, validators: [v] });
  const b = createGenesis({ chainId: CHAIN, timestamp: 1, validators: [v] });
  assert.equal(a.hash, b.hash);
  const { hash, ...body } = a;
  assert.equal(a.hash, hashHex(body));
});

test('mainnet genesis commits to whitepaper and paper hashes', () => {
  const v = createValidator(1);
  const validators = [{ alg: v.alg, publicKey: v.publicKey, address: v.address }];
  const base = { chainId: '01-mainnet-1', timestamp: 1, validators };

  assert.throws(
    () => verifyGenesis(createGenesis(base)),
    /whitepaper_version/,
  );
  assert.throws(
    () => verifyGenesis(createGenesis({
      ...base,
      constitution: { whitepaper_version: 'v1.0', paper_sha256: 'b'.repeat(64) },
    })),
    /whitepaper_sha256/,
  );

  const genesis = createGenesis({
    ...base,
    constitution: {
      whitepaper_version: 'v1.0',
      whitepaper_sha256: 'a'.repeat(64),
      whitepaper_uri: 'https://01.run/whitepaper/01-genesis-whitepaper-v1.0.pdf',
      paper_sha256: 'b'.repeat(64),
      paper_uri: 'https://01.run/paper/01-paper-v1.0.pdf',
    },
  });
  assert.equal(verifyGenesis(genesis), genesis.hash);
});

