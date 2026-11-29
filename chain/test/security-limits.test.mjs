import test from 'node:test';
import assert from 'node:assert/strict';
import { createGenesis, genesisState, makeBlock, applyBlock } from '../src/chain.mjs';
import { createIdentity, createValidator, registerEvent, ownerEvent } from '../src/identity.mjs';
import { eventBody, eventDigest, signEvent } from '../src/events.mjs';
import { sign } from '../src/crypto.mjs';

const CHAIN = '01-genesis-limits';

function setup(params = {}) {
  const validator = createValidator(1);
  const genesis = createGenesis({
    chainId: CHAIN,
    timestamp: 1790000000,
    validators: [validator],
    params,
  });
  const state = genesisState(genesis);
  return { validator, genesis, state };
}

test('block larger than max_block_bytes is rejected', () => {
  // ML-DSA-65 签名本身已超过 6000 字节上限，任何真实签名区块都必须被拒绝。
  const { validator, genesis, state } = setup({ max_block_bytes: 6000 });
  const alice = createIdentity();
  const block = makeBlock({ state, validator, events: [registerEvent(CHAIN, alice, 1000)], timestamp: 1000 });
  assert.throws(() => applyBlock(genesis, state, block), /max_block_bytes/);
});

test('event larger than max_event_bytes is rejected', () => {
  const { validator, genesis, state } = setup({ max_event_bytes: 100 });
  const alice = createIdentity();
  const block = makeBlock({ state, validator, events: [registerEvent(CHAIN, alice, 1000)], timestamp: 1000 });
  assert.throws(() => applyBlock(genesis, state, block), /max_event_bytes/);
});

test('block timestamp regression is rejected', () => {
  const { validator, genesis, state } = setup();
  const alice = createIdentity();
  const first = makeBlock({ state, validator, events: [registerEvent(CHAIN, alice, 1000)], timestamp: 1000 });
  const next = applyBlock(genesis, state, first);
  const second = makeBlock({ state: next, validator, events: [], timestamp: 999 });
  assert.throws(() => applyBlock(genesis, next, second), /timestamp regression/);
});

test('schema-invalid event is rejected at block application', () => {
  const { validator, genesis, state } = setup();
  const alice = createIdentity();
  const first = makeBlock({ state, validator, events: [registerEvent(CHAIN, alice, 1000)], timestamp: 1000 });
  const next = applyBlock(genesis, state, first);
  const body = {
    type: 'social.group',
    identity: alice.id,
    actor: alice.id,
    seq: 1,
    timestamp: 1010,
    payload: { group_id: 'g1', kind: 'family' },
  };
  const bad = signEvent(CHAIN, body, alice.secretKey, alice.alg);
  const block = makeBlock({ state: next, validator, events: [bad], timestamp: 1010 });
  assert.throws(() => applyBlock(genesis, next, block), /name is required/);
});

test('event.record with malformed content hash is rejected', () => {
  const { validator, genesis, state } = setup();
  const alice = createIdentity();
  const first = makeBlock({ state, validator, events: [registerEvent(CHAIN, alice, 1000)], timestamp: 1000 });
  const next = applyBlock(genesis, state, first);
  const record = ownerEvent(CHAIN, alice, 1, 'event.record', 1010, { content_hash: 'zz' });
  const block = makeBlock({ state: next, validator, events: [record], timestamp: 1010 });
  assert.throws(() => applyBlock(genesis, next, block), /content_hash/);
});

test('unknown event type is rejected at signing and at block application', () => {
  const { validator, genesis, state } = setup();
  const alice = createIdentity();
  const first = makeBlock({ state, validator, events: [registerEvent(CHAIN, alice, 1000)], timestamp: 1000 });
  const next = applyBlock(genesis, state, first);

  const body = {
    type: 'future.unregistered',
    identity: alice.id,
    actor: alice.id,
    seq: 1,
    timestamp: 1010,
    payload: { note: 'forward compat' },
  };
  // 严格白名单：未知类型在标准创建入口就被拒绝。
  assert.throws(() => eventBody(body), /unknown event type/);

  // 手工构造合法签名也必须在状态机应用阶段被整块拒绝。
  const forged = { ...body, signature: sign(alice.alg, eventDigest(CHAIN, body), alice.secretKey) };
  const block = makeBlock({ state: next, validator, events: [forged], timestamp: 1010 });
  assert.throws(() => applyBlock(genesis, next, block), /unsupported event type|unknown event type/);
});

test('inheritance memorial plan is validated and persisted', () => {
  const { validator, genesis, state } = setup();
  const alice = createIdentity();
  const bob = createIdentity();
  const first = makeBlock({
    state,
    validator,
    events: [registerEvent(CHAIN, alice, 1000), registerEvent(CHAIN, bob, 1000)],
    timestamp: 1000,
  });
  const next = applyBlock(genesis, state, first);
  const base = {
    heirs: [bob.id],
    threshold: 1,
    inactivity_seconds: 86400,
    grace_seconds: 86400,
  };
  const configure = ownerEvent(CHAIN, alice, 1, 'inheritance.configure', 1010, {
    ...base,
    memorial: { plan: 'hall', visibility: 'family' },
  });
  const final = applyBlock(
    genesis,
    next,
    makeBlock({ state: next, validator, events: [configure], timestamp: 1010 }),
  );
  assert.deepEqual(final.identities.get(alice.id).inheritance.memorial, {
    plan: 'hall',
    visibility: 'family',
  });

  const bad = ownerEvent(CHAIN, alice, 2, 'inheritance.configure', 1020, {
    ...base,
    memorial: { plan: 'gold', visibility: 'public' },
  });
  assert.throws(
    () => applyBlock(genesis, final, makeBlock({ state: final, validator, events: [bad], timestamp: 1020 })),
    /invalid memorial plan/,
  );
});

test('valid events still apply after limits and schema checks', () => {
  const { validator, genesis, state } = setup();
  const alice = createIdentity();
  const first = makeBlock({ state, validator, events: [registerEvent(CHAIN, alice, 1000)], timestamp: 1000 });
  const next = applyBlock(genesis, state, first);
  const record = ownerEvent(CHAIN, alice, 1, 'event.record', 1010, { content_hash: 'aa'.repeat(32) });
  const block = makeBlock({ state: next, validator, events: [record], timestamp: 1010 });
  const final = applyBlock(genesis, next, block);
  assert.equal(final.height, 2);
  assert.equal(final.lastTimestamp, 1010);
  assert.equal(final.blobs.has('aa'.repeat(32)), true);
});
