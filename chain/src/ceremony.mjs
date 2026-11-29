// 01 Chain 创世仪式工具：验证者自证贡献、收集排序、生成创世块、校验不可变宪法。
import { validatorAddress, encode, sign, verify, hashHex } from './crypto.mjs';
import { createGenesis, CONSTITUTION } from './chain.mjs';
import { createValidator } from './identity.mjs';

export function contributionDigest(chainId, address, publicKey) {
  return encode({
    domain: '01:ceremony-contribution:v1',
    chain_id: chainId,
    address,
    public_key: publicKey,
  });
}

// 每个验证者本地生成密钥，只公开公钥和自签名贡献，私钥永不离开本机。
export function makeContribution(chainId, validator = createValidator(1)) {
  return {
    chain_id: chainId,
    alg: validator.alg,
    public_key: validator.publicKey,
    address: validator.address,
    proof: sign(
      validator.alg,
      contributionDigest(chainId, validator.address, validator.publicKey),
      validator.secretKey,
    ),
  };
}

export function verifyContribution(contribution, chainId) {
  if (!contribution || typeof contribution !== 'object') throw new Error('invalid contribution');
  if (contribution.chain_id !== chainId) throw new Error('contribution chain id mismatch');
  if (![1, 2, 3].includes(contribution.alg)) throw new Error('invalid contribution algorithm');
  if (typeof contribution.public_key !== 'string' || typeof contribution.proof !== 'string') {
    throw new Error('contribution requires public_key and proof');
  }
  const expected = validatorAddress({ alg: contribution.alg, publicKey: contribution.public_key });
  if (expected !== contribution.address) throw new Error('contribution address does not match public key');
  const digest = contributionDigest(chainId, contribution.address, contribution.public_key);
  if (!verify(contribution.alg, contribution.proof, digest, contribution.public_key)) {
    throw new Error('contribution proof is invalid');
  }
  return true;
}

// 收集贡献时按地址排序，任何输入顺序都得到同一个创世哈希。
export function collectGenesis({ chainId, timestamp, contributions, params = {}, constitution = {} }) {
  if (!Array.isArray(contributions) || contributions.length === 0) throw new Error('contributions required');
  const seen = new Set();
  const validators = [];
  for (const contribution of contributions) {
    verifyContribution(contribution, chainId);
    if (seen.has(contribution.address)) throw new Error(`duplicate validator: ${contribution.address}`);
    seen.add(contribution.address);
    validators.push({
      alg: contribution.alg,
      publicKey: contribution.public_key,
      address: contribution.address,
    });
  }
  return createGenesis({ chainId, timestamp, validators, params, constitution });
}

const DOCUMENT_HASH_FIELDS = ['whitepaper_sha256', 'paper_sha256'];

function isSha256Hex(value) {
  return typeof value === 'string' && /^[0-9a-f]{64}$/.test(value);
}

// 创世文件只能被验证，不能被“修复”。任何字段改动都会让哈希不匹配。
export function verifyGenesis(genesis) {
  if (!genesis || typeof genesis !== 'object') throw new Error('invalid genesis');
  const { hash, ...body } = genesis;
  if (typeof hash !== 'string') throw new Error('genesis hash missing');
  if (hashHex(body) !== hash) throw new Error('genesis hash mismatch');
  if (!Array.isArray(genesis.validators) || genesis.validators.length === 0) {
    throw new Error('genesis validators required');
  }
  const seen = new Set();
  let previous = null;
  for (const validator of genesis.validators) {
    if (![1, 2, 3].includes(validator.alg)) throw new Error('invalid validator algorithm');
    const expected = validatorAddress({ alg: validator.alg, publicKey: validator.public_key });
    if (expected !== validator.address) throw new Error('validator address mismatch');
    if (seen.has(validator.address)) throw new Error('duplicate validator');
    if (previous !== null && previous.localeCompare(validator.address) > 0) {
      throw new Error('validators are not canonically ordered');
    }
    previous = validator.address;
    seen.add(validator.address);
  }
  const constitution = genesis.constitution ?? {};
  for (const [key, value] of Object.entries(CONSTITUTION)) {
    if (constitution[key] !== value) throw new Error(`constitution violation: ${key}`);
  }
  // 主网创世必须承诺白皮书与论文：两份文档先定稿，哈希再进创世。
  if (String(genesis.chain_id).startsWith('01-mainnet')) {
    if (typeof constitution.whitepaper_version !== 'string' || constitution.whitepaper_version.length === 0) {
      throw new Error('mainnet genesis requires whitepaper_version');
    }
    for (const field of DOCUMENT_HASH_FIELDS) {
      if (!isSha256Hex(constitution[field])) {
        throw new Error(`mainnet genesis requires ${field} as lowercase SHA-256 hex`);
      }
    }
  }
  return hash;
}
