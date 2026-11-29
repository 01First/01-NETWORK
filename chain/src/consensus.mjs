// 01 Chain BFT 共识原语。
// 轮次制两阶段投票（prevote / precommit），法定人数 2/3+，
// 提案人按高度与轮次确定性轮换，所有消息用 ML-DSA 签名并做域分离。
import { encode, sign, verify } from './crypto.mjs';
import { blockHash as computeBlockHash } from './events.mjs';

export const VOTE_TYPES = new Set(['prevote', 'precommit']);

export function quorumSize(validatorCount) {
  if (!Number.isInteger(validatorCount) || validatorCount < 1) throw new Error('validator set required');
  return Math.floor((2 * validatorCount) / 3) + 1;
}

export function proposerFor(validators, height, round) {
  if (!Array.isArray(validators) || validators.length === 0) throw new Error('validator set required');
  if (!Number.isInteger(height) || height < 1) throw new Error('invalid height');
  if (!Number.isInteger(round) || round < 0) throw new Error('invalid round');
  return validators[(height + round) % validators.length];
}

export function proposalDigest(chainId, height, round, blockHash) {
  return encode({ domain: '01:proposal:v1', chain_id: chainId, height, round, block_hash: blockHash });
}

export function signProposal(chainId, { height, round, block }, validator) {
  const blockHash = computeBlockHash(block);
  return {
    t: 'proposal',
    height,
    round,
    block_hash: blockHash,
    block,
    proposer: validator.address,
    sig: sign(validator.alg, proposalDigest(chainId, height, round, blockHash), validator.secretKey),
  };
}

export function verifyProposal(chainId, proposal, validator) {
  try {
    if (!proposal || proposal.t !== 'proposal') return false;
    if (proposal.proposer !== validator.address) return false;
    if (!Number.isInteger(proposal.height) || !Number.isInteger(proposal.round)) return false;
    if (typeof proposal.block_hash !== 'string' || !proposal.block) return false;
    if (computeBlockHash(proposal.block) !== proposal.block_hash) return false;
    return verify(
      validator.alg,
      proposal.sig,
      proposalDigest(chainId, proposal.height, proposal.round, proposal.block_hash),
      validator.public_key ?? validator.publicKey,
    );
  } catch {
    return false;
  }
}

export function voteDigest(chainId, height, round, type, blockHash) {
  return encode({
    domain: '01:vote:v1',
    chain_id: chainId,
    height,
    round,
    type,
    block_hash: blockHash ?? null,
  });
}

export function signVote(chainId, { height, round, type, blockHash }, validator) {
  if (!VOTE_TYPES.has(type)) throw new Error(`invalid vote type: ${type}`);
  return {
    t: type,
    height,
    round,
    block_hash: blockHash ?? null,
    voter: validator.address,
    sig: sign(validator.alg, voteDigest(chainId, height, round, type, blockHash), validator.secretKey),
  };
}

export function verifyVote(chainId, vote, validator) {
  try {
    if (!vote || !VOTE_TYPES.has(vote.t)) return false;
    if (vote.voter !== validator.address) return false;
    if (!Number.isInteger(vote.height) || !Number.isInteger(vote.round)) return false;
    return verify(
      validator.alg,
      vote.sig,
      voteDigest(chainId, vote.height, vote.round, vote.t, vote.block_hash),
      validator.public_key ?? validator.publicKey,
    );
  } catch {
    return false;
  }
}

// 同一轮内按投票人去重的计票器。block_hash 为 null 表示空票（用于视图切换）。
export class VoteTally {
  constructor() {
    this.byVoter = new Map();
    this.byHash = new Map();
  }

  add(vote) {
    if (this.byVoter.has(vote.voter)) return false;
    this.byVoter.set(vote.voter, vote);
    const key = vote.block_hash ?? 'nil';
    if (!this.byHash.has(key)) this.byHash.set(key, []);
    this.byHash.get(key).push(vote);
    return true;
  }

  count(blockHash) {
    return this.byHash.get(blockHash ?? 'nil')?.length ?? 0;
  }

  list(blockHash) {
    return this.byHash.get(blockHash ?? 'nil') ?? [];
  }

  hasQuorum(blockHash, quorum) {
    return this.count(blockHash) >= quorum;
  }

  clear() {
    this.byVoter.clear();
    this.byHash.clear();
  }
}
