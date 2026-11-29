import test from 'node:test';
import assert from 'node:assert/strict';
import { createGenesis, genesisState, makeBlock, applyBlock, verifyChain } from '../src/chain.mjs';
import { createValidator } from '../src/identity.mjs';
import { keygen } from '../src/crypto.mjs';
import {
  createNodeDescriptor,
  nodeRegisterHash,
  nodeRevokeHash,
  makeNodeApproval,
  registerNodeEvent,
  revokeNodeEvent,
} from '../src/registry.mjs';

function setup() {
  const validators = Array.from({ length: 4 }, () => createValidator(1));
  const genesis = createGenesis({
    chainId: '01-node-chain',
    timestamp: 1790000000,
    validators,
  });
  return { validators, genesis, state: genesisState(genesis) };
}

function descriptor(roles = ['storage']) {
  return createNodeDescriptor({
    identity: keygen(1),
    roles,
    endpoint: 'https://sg.storage.01.run',
    jurisdiction: 'SG',
  });
}

function approvals(validators, chainId, action, nodeId, payloadHash, count = 3) {
  return validators
    .slice(0, count)
    .map((validator) => makeNodeApproval(chainId, action, nodeId, payloadHash, validator));
}

test('node registration and revocation require 2/3+ validator approvals on-chain', () => {
  const { validators, genesis, state: initial } = setup();
  const node = descriptor();
  const registerHash = nodeRegisterHash(node);
  const register = registerNodeEvent({
    chainId: genesis.chain_id,
    descriptor: node,
    registrar: validators[0],
    approvals: approvals(validators, genesis.chain_id, 'node.register', node.node_id, registerHash),
    timestamp: 1000,
  });
  const block1 = makeBlock({ state: initial, validator: validators[0], events: [register], timestamp: 1000 });
  const state1 = applyBlock(genesis, initial, block1);

  assert.equal(state1.nodes.size, 1);
  assert.equal(state1.nodes.get(node.node_id).status, 'active');
  assert.equal(state1.activeNodes('storage').length, 1);
  assert.deepEqual(state1.nodeDistribution('storage').countries, ['SG']);

  const reason = 'key compromise';
  const revokeHash = nodeRevokeHash(node.node_id, reason);
  const revoke = revokeNodeEvent({
    chainId: genesis.chain_id,
    nodeId: node.node_id,
    reason,
    registrar: validators[1],
    approvals: approvals(validators, genesis.chain_id, 'node.revoke', node.node_id, revokeHash),
    timestamp: 1010,
  });
  const block2 = makeBlock({ state: state1, validator: validators[1], events: [revoke], timestamp: 1010 });
  const state2 = applyBlock(genesis, state1, block2);

  assert.equal(state2.nodes.get(node.node_id).status, 'revoked');
  assert.equal(state2.activeNodes('storage').length, 0);
  assert.equal(state2.summary().nodes, 1);
  assert.equal(state2.summary().active_nodes, 0);

  const replayed = verifyChain(genesis, [block1, block2]);
  assert.equal(replayed.nodes.get(node.node_id).status, 'revoked');
  assert.equal(replayed.activeNodes('storage').length, 0);
});

test('node registration below quorum or with a tampered descriptor is rejected', () => {
  const { validators, genesis, state } = setup();
  const node = descriptor();
  const hash = nodeRegisterHash(node);

  const underQuorum = registerNodeEvent({
    chainId: genesis.chain_id,
    descriptor: node,
    registrar: validators[0],
    approvals: approvals(validators, genesis.chain_id, 'node.register', node.node_id, hash, 2),
    timestamp: 1000,
  });
  const block = makeBlock({ state, validator: validators[0], events: [underQuorum], timestamp: 1000 });
  assert.throws(() => applyBlock(genesis, state, block), /need 3 validator approvals/);

  const tampered = { ...node, endpoint: 'https://evil.example' };
  const tamperedHash = nodeRegisterHash(tampered);
  const badDescriptor = registerNodeEvent({
    chainId: genesis.chain_id,
    descriptor: tampered,
    registrar: validators[0],
    approvals: approvals(validators, genesis.chain_id, 'node.register', tampered.node_id, tamperedHash),
    timestamp: 1000,
  });
  const badBlock = makeBlock({ state, validator: validators[0], events: [badDescriptor], timestamp: 1000 });
  assert.throws(() => applyBlock(genesis, state, badBlock), /invalid node descriptor/);
});

test('consensus validator set stays fixed and duplicate registration is rejected', () => {
  const { validators, genesis, state: initial } = setup();
  const validatorRole = descriptor(['validator']);
  const event = registerNodeEvent({
    chainId: genesis.chain_id,
    descriptor: validatorRole,
    registrar: validators[0],
    approvals: approvals(
      validators,
      genesis.chain_id,
      'node.register',
      validatorRole.node_id,
      nodeRegisterHash(validatorRole),
    ),
    timestamp: 1000,
  });
  const block = makeBlock({ state: initial, validator: validators[0], events: [event], timestamp: 1000 });
  assert.throws(() => applyBlock(genesis, initial, block), /validator set is fixed by genesis/);

  const node = descriptor();
  const register = registerNodeEvent({
    chainId: genesis.chain_id,
    descriptor: node,
    registrar: validators[0],
    approvals: approvals(
      validators,
      genesis.chain_id,
      'node.register',
      node.node_id,
      nodeRegisterHash(node),
    ),
    timestamp: 1000,
  });
  const block1 = makeBlock({ state: initial, validator: validators[0], events: [register], timestamp: 1000 });
  const state1 = applyBlock(genesis, initial, block1);

  const duplicateBlock = makeBlock({ state: state1, validator: validators[1], events: [register], timestamp: 1010 });
  assert.throws(() => applyBlock(genesis, state1, duplicateBlock), /already registered/);
});
