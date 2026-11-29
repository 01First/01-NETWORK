// Genesis, block production and validation for the 01 Chain reference devnet.
import { hashHex, encode, validatorAddress } from './crypto.mjs';
import { ChainState } from './state.mjs';
import { blockBody, signBlock, verifyBlockSignature, blockHash } from './events.mjs';

export const DEFAULT_PARAMS = {
  block_time_seconds: 3,
  max_block_bytes: 1048576,
  max_event_bytes: 65536,
  default_inactivity_seconds: 31536000,
  default_grace_seconds: 7776000,
  legacy_claim_deadline_height: 10512000,
};

export const CONSTITUTION = {
  no_admin_keys: true,
  no_protocol_upgrade: true,
  ecdsa_in_consensus: false,
  transferable_native_token: false,
  foundation_revenue_bps: 2000,
  privacy: 'client-side-encryption-only',
  identity_model: 'immutable-id-rotatable-keys',
};

export function createGenesis({ chainId = '01-genesis-0', timestamp, validators, params = {}, constitution = {} }) {
  if (!Array.isArray(validators) || validators.length === 0) throw new Error('validators required');
  // 验证者按地址排序，保证任何收集顺序都得到同一个创世哈希。
  const canonicalValidators = validators
    .map((v) => ({ alg: v.alg, public_key: v.publicKey, address: v.address }))
    .sort((a, b) => a.address.localeCompare(b.address));
  for (const v of canonicalValidators) {
    if (validatorAddress({ alg: v.alg, publicKey: v.public_key }) !== v.address) {
      throw new Error(`validator address mismatch: ${v.address}`);
    }
  }
  const body = {
    chain_id: chainId,
    protocol_version: '1.0.0',
    created_at: timestamp,
    algorithm_registry: [
      { id: 1, name: 'ML-DSA-65' },
      { id: 2, name: 'SLH-DSA-SHA2-128s' },
      { id: 3, name: 'ML-DSA-87' },
    ],
    validators: canonicalValidators,
    params: { ...DEFAULT_PARAMS, ...params },
    constitution: { ...CONSTITUTION, ...constitution },
  };
  return { ...body, hash: hashHex(body) };
}

export function genesisState(genesis) {
  return new ChainState(genesis);
}

export function makeBlock({ state, validator, events, timestamp }) {
  const height = state.height + 1;
  const body = blockBody({
    height,
    prev_hash: state.lastHash,
    timestamp,
    proposer: validator.address,
    events,
  });
  const block = signBlock(state.chainId, body, validator.secretKey, validator.alg);
  return block;
}

export function applyBlock(genesis, state, block) {
  if (block.height !== state.height + 1) throw new Error(`bad height: expected ${state.height + 1}, got ${block.height}`);
  if (block.prev_hash !== state.lastHash) throw new Error('bad prev_hash');
  const validator = genesis.validators.find((v) => v.address === block.proposer);
  if (!validator) throw new Error('unknown proposer');
  if (!verifyBlockSignature(genesis.chain_id, block, validator.alg, validator.public_key)) {
    throw new Error('bad block signature');
  }

  // 创世参数里的容量与时间约束必须真正执行，否则可被超大区块拖垮节点。
  const params = genesis.params ?? {};
  const maxBlockBytes = params.max_block_bytes ?? DEFAULT_PARAMS.max_block_bytes;
  const maxEventBytes = params.max_event_bytes ?? DEFAULT_PARAMS.max_event_bytes;
  if (encode(block).length > maxBlockBytes) throw new Error('block exceeds max_block_bytes');
  for (const event of block.events) {
    if (encode(event).length > maxEventBytes) throw new Error('event exceeds max_event_bytes');
  }
  if (!Number.isInteger(block.timestamp)) throw new Error('block timestamp must be an integer');
  if (block.timestamp < (state.lastTimestamp ?? 0)) {
    throw new Error('block timestamp regression');
  }

  const next = state.clone();
  for (const event of block.events) {
    next.applyEvent(event, block.height, block.timestamp);
  }
  const h = blockHash(block);
  next.height = block.height;
  next.lastHash = h;
  next.lastTimestamp = block.timestamp;
  for (const event of block.events) {
    const rec = [...next.events.values()].find((r) => r.event === event || r.event.signature === event.signature);
    if (rec) rec.block_hash = h;
  }
  return next;
}

export function verifyChain(genesis, blocks) {
  let state = genesisState(genesis);
  for (const block of blocks) state = applyBlock(genesis, state, block);
  return state;
}
