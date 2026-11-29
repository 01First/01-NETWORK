import test from 'node:test';
import assert from 'node:assert/strict';
import { createGenesis, verifyChain } from '../src/chain.mjs';
import { createValidator, createIdentity, registerEvent, ownerEvent } from '../src/identity.mjs';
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

function sever(node, peers) {
  const addresses = new Set(peers.map((peer) => peer.validator.address));
  for (const socket of node.sockets) {
    if (socket._peer && addresses.has(socket._peer)) socket.destroy();
  }
}

test('3/4 partition keeps committing; isolated validator catches up after heal', async () => {
  const validators = Array.from({ length: 4 }, () => createValidator(1));
  const genesis = createGenesis({
    chainId: '01-partition-test',
    timestamp: 1790000000,
    validators,
    params: { default_inactivity_seconds: 300, default_grace_seconds: 60 },
  });
  const nodes = validators.map((validator) => new ValidatorNode({
    genesis,
    validator,
    roundTimeoutMs: 500,
  }));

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
    assert.equal(new Set(nodes.map((node) => node.lastHash)).size, 1);

    const majority = nodes.slice(0, 3);
    const isolated = nodes[3];
    for (const node of majority) sever(node, [isolated]);
    sever(isolated, majority);

    majority[0].submit(ownerEvent(genesis.chain_id, alice, 1, 'heartbeat', 1010, {}));
    await waitFor(() => majority.every((node) => node.height >= 2), 20000, 'majority commits while split');
    assert.equal(isolated.height, 1, 'isolated validator must not advance');
    assert.equal(new Set(majority.map((node) => node.lastHash)).size, 1, 'majority diverged');

    for (const node of majority) node.addPeers([{ host: '127.0.0.1', port: isolated.port }]);
    isolated.addPeers(majority.map((node) => ({ host: '127.0.0.1', port: node.port })));

    await waitFor(() => nodes.every((node) => node.height >= 2), 15000, 'isolated validator catch-up');
    assert.equal(new Set(nodes.map((node) => node.lastHash)).size, 1, 'hash mismatch after heal');
    assert.ok(isolated.quorumCerts.has(2), 'catch-up must store the quorum certificate');

    isolated.submit(ownerEvent(genesis.chain_id, alice, 2, 'heartbeat', 1020, {}));
    await waitFor(() => nodes.every((node) => node.height >= 3), 20000, 'all four commit after heal');
    assert.equal(new Set(nodes.map((node) => node.lastHash)).size, 1, 'hash mismatch at block 3');

    const replayed = verifyChain(genesis, isolated.blocks);
    assert.equal(replayed.height, 3);
    assert.equal(replayed.identities.get(alice.id).lastSeq, 2);
  } finally {
    for (const node of nodes) node.stop();
  }
});
