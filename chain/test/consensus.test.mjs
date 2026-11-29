import test from 'node:test';
import assert from 'node:assert/strict';
import { createGenesis, genesisState, makeBlock } from '../src/chain.mjs';
import { createValidator } from '../src/identity.mjs';
import {
  quorumSize,
  proposerFor,
  signVote,
  verifyVote,
  signProposal,
  verifyProposal,
} from '../src/consensus.mjs';
import { makeContribution, collectGenesis, verifyGenesis } from '../src/ceremony.mjs';
import { hashHex } from '../src/crypto.mjs';

const CHAIN = '01-consensus-test';

function makeValidators(count) {
  return Array.from({ length: count }, () => createValidator(1));
}

test('quorum is strict 2/3+', () => {
  assert.equal(quorumSize(1), 1);
  assert.equal(quorumSize(3), 3);
  assert.equal(quorumSize(4), 3);
  assert.equal(quorumSize(7), 5);
  assert.equal(quorumSize(10), 7);
  assert.throws(() => quorumSize(0));
});

test('proposer rotation is deterministic and covers every validator', () => {
  const validators = makeValidators(4);
  const ordered = [...validators].sort((a, b) => a.address.localeCompare(b.address));
  const seen = new Set();
  for (let round = 0; round < 4; round += 1) seen.add(proposerFor(ordered, 1, round).address);
  assert.equal(seen.size, 4);
  assert.equal(proposerFor(ordered, 1, 0).address, ordered[1].address);
  assert.equal(proposerFor(ordered, 2, 0).address, ordered[2].address);
  assert.equal(proposerFor(ordered, 1, 3).address, ordered[0].address);
});

test('votes are signed, bound to round and reject tampering', () => {
  const validators = makeValidators(3);
  const [a, b] = validators;
  const vote = signVote(CHAIN, { height: 1, round: 0, type: 'prevote', blockHash: 'aa'.repeat(32) }, a);
  assert.equal(verifyVote(CHAIN, vote, a), true);
  assert.equal(verifyVote(CHAIN, vote, b), false);

  const tamperedHash = { ...vote, block_hash: 'bb'.repeat(32) };
  assert.equal(verifyVote(CHAIN, tamperedHash, a), false);

  const tamperedRound = { ...vote, round: 1 };
  assert.equal(verifyVote(CHAIN, tamperedRound, a), false);

  const impersonated = { ...vote, voter: b.address };
  assert.equal(verifyVote(CHAIN, impersonated, b), false);

  assert.equal(verifyVote('other-chain', vote, a), false);
});

test('proposal signature binds proposer, height, round and block hash', () => {
  const validators = makeValidators(4);
  const ordered = [...validators].sort((a, b) => a.address.localeCompare(b.address));
  const genesis = createGenesis({ chainId: CHAIN, timestamp: 1, validators });
  const state = genesisState(genesis);
  const proposer = proposerFor(genesis.validators, 1, 0);
  const validator = ordered.find((v) => v.address === proposer.address);
  const block = makeBlock({ state, validator, events: [], timestamp: 100 });
  const proposal = signProposal(CHAIN, { height: 1, round: 0, block }, validator);
  const genesisValidator = genesis.validators.find((v) => v.address === validator.address);

  assert.equal(verifyProposal(CHAIN, proposal, genesisValidator), true);
  assert.equal(verifyProposal(CHAIN, { ...proposal, round: 1 }, genesisValidator), false);
  assert.equal(verifyProposal(CHAIN, proposal, genesis.validators.find((v) => v.address !== validator.address)), false);

  const tamperedBlock = structuredClone(proposal);
  tamperedBlock.block.timestamp = 101;
  assert.equal(verifyProposal(CHAIN, tamperedBlock, genesisValidator), false);
});

test('genesis ceremony is order independent and verifiable', () => {
  const contributions = makeValidators(4).map((validator) => makeContribution(CHAIN, validator));
  const forward = collectGenesis({ chainId: CHAIN, timestamp: 1790000000, contributions });
  const backward = collectGenesis({ chainId: CHAIN, timestamp: 1790000000, contributions: [...contributions].reverse() });
  const shuffled = collectGenesis({
    chainId: CHAIN,
    timestamp: 1790000000,
    contributions: [contributions[2], contributions[0], contributions[3], contributions[1]],
  });

  assert.equal(forward.hash, backward.hash);
  assert.equal(forward.hash, shuffled.hash);
  assert.equal(verifyGenesis(forward), forward.hash);
  assert.deepEqual(
    forward.validators.map((v) => v.address),
    [...forward.validators.map((v) => v.address)].sort((a, b) => a.localeCompare(b)),
  );
});

test('ceremony rejects duplicates, forged proofs and constitution violations', () => {
  const contributions = makeValidators(2).map((validator) => makeContribution(CHAIN, validator));
  assert.throws(() => collectGenesis({
    chainId: CHAIN,
    timestamp: 1,
    contributions: [contributions[0], contributions[0]],
  }), /duplicate/);

  const forged = { ...contributions[0], address: contributions[1].address };
  assert.throws(() => collectGenesis({ chainId: CHAIN, timestamp: 1, contributions: [forged] }), /address does not match/);

  const badProof = { ...contributions[0], proof: contributions[1].proof };
  assert.throws(() => collectGenesis({ chainId: CHAIN, timestamp: 1, contributions: [badProof] }), /proof is invalid/);

  const genesis = collectGenesis({ chainId: CHAIN, timestamp: 1, contributions });
  const violated = {
    ...genesis,
    constitution: { ...genesis.constitution, no_admin_keys: false },
  };
  // 重新计算哈希以证明：即使哈希自洽，宪法字段也会被独立拦截。
  const { hash, ...body } = violated;
  violated.hash = hashHex(body);
  assert.throws(() => verifyGenesis(violated), /constitution violation/);
});

test('tampered genesis is rejected by hash', () => {
  const contributions = makeValidators(2).map((validator) => makeContribution(CHAIN, validator));
  const genesis = collectGenesis({ chainId: CHAIN, timestamp: 1, contributions });
  const tampered = structuredClone(genesis);
  tampered.params.block_time_seconds = 1;
  assert.throws(() => verifyGenesis(tampered), /hash mismatch/);
});
