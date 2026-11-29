// 01 Chain 签名检查点：2/3+ 验证者对同一高度和区块哈希签名，归档节点据此校验历史。
import { sign, verify, encode, hashHex } from './crypto.mjs';

function checkpointBody({ chainId, height, blockHash, timestamp }) {
  return {
    domain: '01:checkpoint:v1',
    chain_id: chainId,
    height,
    block_hash: blockHash,
    timestamp,
  };
}

export function createCheckpointCertificate({
  chainId,
  height,
  blockHash,
  timestamp = new Date().toISOString(),
  validators,
  threshold,
}) {
  if (!Number.isInteger(height) || height < 0) throw new Error('invalid height');
  if (typeof blockHash !== 'string' || blockHash.length === 0) throw new Error('block hash required');
  if (!Array.isArray(validators) || validators.length === 0) throw new Error('validators required');
  const required = threshold ?? Math.floor((validators.length * 2) / 3) + 1;
  if (!Number.isInteger(required) || required < 1 || required > validators.length) {
    throw new Error('invalid threshold');
  }
  const body = checkpointBody({ chainId, height, blockHash, timestamp });
  const signatures = validators.map((validator) => ({
    validator: validator.address,
    alg: validator.alg ?? 1,
    signature: sign(validator.alg ?? 1, encode(body), validator.secretKey),
  }));
  return { ...body, threshold: required, signatures };
}

export function checkpointHash(certificate) {
  const { signatures, ...body } = certificate;
  return hashHex({ ...body, signers: signatures.map((entry) => entry.validator).sort() });
}

export function verifyCheckpointCertificate(certificate, validators, threshold = certificate?.threshold) {
  if (!certificate || certificate.domain !== '01:checkpoint:v1') return false;
  if (!Number.isInteger(certificate.height) || certificate.height < 0) return false;
  if (!Number.isInteger(threshold) || threshold < 1) return false;
  const registry = new Map(validators.map((validator) => [validator.address, validator]));
  const body = checkpointBody({
    chainId: certificate.chain_id,
    height: certificate.height,
    blockHash: certificate.block_hash,
    timestamp: certificate.timestamp,
  });
  const signers = new Set();
  for (const entry of certificate.signatures ?? []) {
    if (!entry || signers.has(entry.validator)) continue;
    const validator = registry.get(entry.validator);
    if (!validator) continue;
    if (!verify(validator.alg ?? 1, entry.signature, encode(body), validator.publicKey)) continue;
    signers.add(entry.validator);
  }
  return signers.size >= threshold;
}

export class CheckpointArchive {
  constructor({ validators, threshold }) {
    if (!Array.isArray(validators) || validators.length === 0) throw new Error('validators required');
    this.validators = validators;
    this.threshold = threshold ?? Math.floor((validators.length * 2) / 3) + 1;
    this.byHeight = new Map();
    this.latest = null;
  }

  add(certificate) {
    if (!verifyCheckpointCertificate(certificate, this.validators, this.threshold)) {
      throw new Error('invalid checkpoint certificate');
    }
    const existing = this.byHeight.get(certificate.height);
    if (existing && existing.block_hash !== certificate.block_hash) {
      throw new Error(`conflicting checkpoint at height ${certificate.height}`);
    }
    this.byHeight.set(certificate.height, certificate);
    if (!this.latest || certificate.height > this.latest.height) this.latest = certificate;
    return certificate;
  }

  get(height) {
    return this.byHeight.get(height) ?? null;
  }

  history() {
    return [...this.byHeight.values()].sort((left, right) => left.height - right.height);
  }

  head() {
    return this.latest;
  }
}
