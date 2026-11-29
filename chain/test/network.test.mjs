import test from 'node:test';
import assert from 'node:assert/strict';
import { createGenesis, makeBlock, verifyChain } from '../src/chain.mjs';
import { createValidator, createIdentity, registerEvent, ownerEvent } from '../src/identity.mjs';
import { proposerFor, signProposal } from '../src/consensus.mjs';
import { ValidatorNode } from '../src/network.mjs';

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function waitFor(check, timeoutMs, label) {
  const started = Date.now();
  while (Date.now() - started < timeoutMs) {
    if (check()) return;
    await sleep(25);
  }
  throw new Error(`timeout waiting for ${label}`);
}

test('4 validators reach BFT consensus over TCP and continue with 1 offline', async () => {
  const validators = Array.from({ length: 4 }, () => createValidator(1));
  const genesis = createGenesis({
    chainId: '01-net-test',
    timestamp: 1790000000,
    validators,
    params: { default_inactivity_seconds: 300, default_grace_seconds: 60 },
  });

  const nodes = validators.map((validator) => new ValidatorNode({
    genesis,
    validator,
    roundTimeoutMs: 500,
  }));
  const logs = [];
  for (const node of nodes) node.logger = (line) => logs.push(line);

  try {
    for (const node of nodes) await node.start();
    for (const node of nodes) {
      node.addPeers(nodes
        .filter((other) => other !== node)
        .map((other) => ({ host: '127.0.0.1', port: other.port })));
    }
    await waitFor(() => nodes.every((node) => node.peerCount() >= 3), 10000, 'p2p mesh');

    const alice = createIdentity({ displayName: 'Alice' });
    nodes[0].submit(registerEvent(genesis.chain_id, alice, 1000));

    await waitFor(() => nodes.every((node) => node.height >= 1), 20000, 'block 1');
    assert.equal(new Set(nodes.map((node) => node.lastHash)).size, 1, 'validators diverged at block 1');
    assert.ok(nodes.every((node) => node.blocks.length === 1));

    // 停掉高度 2 第 0 轮的真实提案人，验证视图切换与 3/4 法定人数。
    const nextProposer = proposerFor(genesis.validators, 2, 0);
    const offline = nodes.find((node) => node.validator.address === nextProposer.address);
    assert.ok(offline, 'proposer node must exist');
    offline.stop();
    const online = nodes.filter((node) => node !== offline);

    online[0].submit(ownerEvent(genesis.chain_id, alice, 1, 'heartbeat', 1010, {}));
    await waitFor(() => online.every((node) => node.height >= 2), 30000, 'block 2 with one offline validator');
    assert.equal(new Set(online.map((node) => node.lastHash)).size, 1, 'online validators diverged at block 2');
    assert.equal(offline.height, 1, 'offline validator must stay at height 1');
    assert.ok(logs.some((line) => line.includes('round timeout')), 'view change must happen');

    const replayed = verifyChain(genesis, online[0].blocks);
    assert.equal(replayed.height, 2);
    assert.equal(replayed.identities.size, 1);
    assert.equal(replayed.identities.get(alice.id).lastSeq, 1);
  } finally {
    for (const node of nodes) node.stop();
  }
});

test('rejects proposals timestamped too far in the future', async () => {
  const validator = createValidator(1);
  const genesis = createGenesis({ chainId: '01-future-time-test', timestamp: 1790000000, validators: [validator] });
  const node = new ValidatorNode({ genesis, validator, roundTimeoutMs: 5000 });
  const nowSeconds = Math.floor(Date.now() / 1000);
  try {
    const alice = createIdentity();
    const event = registerEvent(genesis.chain_id, alice, nowSeconds);

    node.step = 'propose';
    node.round = 0;
    const futureBlock = makeBlock({
      state: node.state,
      validator,
      events: [event],
      timestamp: nowSeconds + 301,
    });
    node._handleProposal(signProposal(genesis.chain_id, { height: 1, round: 0, block: futureBlock }, validator));
    assert.equal(node.height, 0, 'future-timestamped proposal must not commit');
    assert.equal(node.proposals.size, 0);

    node.step = 'propose';
    node.round = 0;
    const freshBlock = makeBlock({
      state: node.state,
      validator,
      events: [event],
      timestamp: nowSeconds,
    });
    node._handleProposal(signProposal(genesis.chain_id, { height: 1, round: 0, block: freshBlock }, validator));
    assert.equal(node.height, 1, 'current-timestamped proposal must commit');
    assert.equal(node.blocks.length, 1);
  } finally {
    node.stop();
  }
});
