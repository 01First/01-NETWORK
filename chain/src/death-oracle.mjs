// 01 Chain 死亡证明 oracle：多司法辖区独立见证 + 证据承诺。
// 原始死亡证明不上链，只上哈希；继承人门限审批仍由状态机校验。
import { keygen, nodeAddress, sign, verify, encode, hashHex } from './crypto.mjs';

export function createDeathOracle({ jurisdiction, endpoint = 'local', alg = 1 } = {}) {
  if (!/^[A-Z]{2}$/.test(jurisdiction ?? '')) throw new Error('oracle jurisdiction required (ISO alpha-2)');
  const keys = keygen(alg);
  return {
    oracleId: nodeAddress({ alg, publicKey: keys.publicKey }),
    alg,
    publicKey: keys.publicKey,
    secretKey: keys.secretKey,
    jurisdiction,
    endpoint,
  };
}

function attestationBody({
  chainId,
  identity,
  evidenceHash,
  eventTime,
  oracle,
  timestamp,
}) {
  return {
    domain: '01:death-attestation:v1',
    chain_id: chainId,
    identity,
    evidence_hash: evidenceHash,
    event_time: eventTime,
    oracle_id: oracle.oracleId,
    jurisdiction: oracle.jurisdiction,
    timestamp,
  };
}

export function createDeathAttestation({
  oracle,
  chainId,
  identity,
  evidenceHash,
  eventTime,
  timestamp = new Date().toISOString(),
}) {
  const body = attestationBody({ chainId, identity, evidenceHash, eventTime, oracle, timestamp });
  return { ...body, signature: sign(oracle.alg, encode(body), oracle.secretKey) };
}

export function verifyDeathAttestation(chainId, identity, attestation, oracle) {
  if (!attestation || attestation.domain !== '01:death-attestation:v1') return false;
  if (attestation.chain_id !== chainId || attestation.identity !== identity) return false;
  if (attestation.oracle_id !== oracle.oracleId) return false;
  if (attestation.jurisdiction !== oracle.jurisdiction) return false;
  const { signature, ...body } = attestation;
  return verify(oracle.alg, signature, encode(body), oracle.publicKey);
}

export function buildDeathProof({
  chainId,
  identity,
  evidenceHash,
  eventTime,
  attestations,
  oracles,
  threshold = 2,
  minJurisdictions = 2,
}) {
  if (!Array.isArray(attestations) || attestations.length === 0) throw new Error('attestations required');
  if (!Array.isArray(oracles) || oracles.length === 0) throw new Error('oracles required');
  if (!Number.isInteger(threshold) || threshold < 1) throw new Error('invalid threshold');
  const registry = new Map(oracles.map((oracle) => [oracle.oracleId, oracle]));
  const seen = new Set();
  const valid = [];

  for (const attestation of attestations) {
    if (seen.has(attestation.oracle_id)) throw new Error(`duplicate attestation: ${attestation.oracle_id}`);
    const oracle = registry.get(attestation.oracle_id);
    if (!oracle) throw new Error(`unknown oracle: ${attestation.oracle_id}`);
    if (!verifyDeathAttestation(chainId, identity, attestation, oracle)) {
      throw new Error(`invalid attestation: ${attestation.oracle_id}`);
    }
    if (
      attestation.evidence_hash !== evidenceHash ||
      attestation.event_time !== eventTime
    ) {
      throw new Error(`attestation content mismatch: ${attestation.oracle_id}`);
    }
    seen.add(attestation.oracle_id);
    valid.push(attestation);
  }

  if (valid.length < threshold) throw new Error(`need ${threshold} attestations, got ${valid.length}`);
  const jurisdictions = new Set(valid.map((attestation) => attestation.jurisdiction));
  if (jurisdictions.size < minJurisdictions) {
    throw new Error(`need ${minJurisdictions} jurisdictions, got ${jurisdictions.size}`);
  }

  const proof = {
    domain: '01:death-proof:v1',
    chain_id: chainId,
    identity,
    evidence_hash: evidenceHash,
    event_time: eventTime,
    threshold,
    min_jurisdictions: minJurisdictions,
    attestations: valid.sort((left, right) => left.oracle_id.localeCompare(right.oracle_id)),
  };
  return { proof, proof_hash: hashHex(proof) };
}

export function verifyDeathProof(proof, oracles, { threshold = 2, minJurisdictions = 2 } = {}) {
  if (!proof || proof.domain !== '01:death-proof:v1') return false;
  if (!Number.isInteger(threshold) || threshold < 1) return false;
  if (!Number.isInteger(minJurisdictions) || minJurisdictions < 1) return false;
  if (!Array.isArray(proof.attestations) || !Array.isArray(oracles)) return false;
  const registry = new Map(oracles.map((oracle) => [oracle.oracleId, oracle]));
  const seen = new Set();
  const jurisdictions = new Set();
  for (const attestation of proof.attestations) {
    if (seen.has(attestation.oracle_id)) return false;
    const oracle = registry.get(attestation.oracle_id);
    if (!oracle) return false;
    if (!verifyDeathAttestation(proof.chain_id, proof.identity, attestation, oracle)) return false;
    if (
      attestation.evidence_hash !== proof.evidence_hash ||
      attestation.event_time !== proof.event_time
    ) {
      return false;
    }
    seen.add(attestation.oracle_id);
    jurisdictions.add(attestation.jurisdiction);
  }
  if (seen.size < threshold) return false;
  if (jurisdictions.size < minJurisdictions) return false;
  return true;
}

export function deathProofHash(proof) {
  return hashHex(proof);
}
