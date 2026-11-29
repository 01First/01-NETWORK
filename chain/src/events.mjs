// Canonical event format and signing.
import { encode, hashHex, sign, verify } from './crypto.mjs';
import { validateEventPayload } from './schemas.mjs';

export const EVENT_TYPES = new Set([
  'identity.register',
  'event.record',
  'record.publish',
  'record.visibility',
  'heartbeat',
  'inheritance.configure',
  'inheritance.claim',
  'inheritance.cancel',
  'memorial.enter',
  'key.rotate',
  'node.register',
  'node.revoke',
  'namespace.create',
  'namespace.anchor',
  'stream.anchor',
  'will.publish',
  'announcement.publish',
  'work.publish',
  'ip.claim',
  'contract.sign',
  'contract.fulfill',
  'contract.accept',
  'social.friend',
  'social.block',
  'social.group',
  'social.follow',
]);

export function eventBody({ type, identity, actor, seq, timestamp, payload }) {
  if (!EVENT_TYPES.has(type)) throw new Error(`unknown event type: ${type}`);
  return { type, identity, actor, seq, timestamp, payload: validateEventPayload(type, payload) };
}

export function eventDigest(chainId, body) {
  return encode({ domain: '01:event:v1', chain_id: chainId, ...body });
}

export function signEvent(chainId, body, secretKey, alg) {
  const signature = sign(alg, eventDigest(chainId, body), secretKey);
  return { ...body, signature };
}

export function verifyEvent(chainId, event, alg, publicKey) {
  const { signature, ...body } = event;
  return verify(alg, signature, eventDigest(chainId, body), publicKey);
}

export function eventId(event) {
  const { signature, ...body } = event;
  return hashHex({ domain: '01:event-id:v1', body });
}

export function approvalDigest(chainId, identity, deathProofHash) {
  return encode({ domain: '01:inherit-claim-approval:v1', chain_id: chainId, identity, death_proof_hash: deathProofHash });
}

export function blockBody({ height, prev_hash, timestamp, proposer, events }) {
  return { height, prev_hash, timestamp, proposer, events };
}

export function blockDigest(chainId, body) {
  return encode({ domain: '01:block:v1', chain_id: chainId, ...body });
}

export function signBlock(chainId, body, secretKey, alg) {
  return { ...body, signature: sign(alg, blockDigest(chainId, body), secretKey) };
}

export function verifyBlockSignature(chainId, block, alg, publicKey) {
  const { signature, ...body } = block;
  return verify(alg, signature, blockDigest(chainId, body), publicKey);
}

export function blockHash(block) {
  return hashHex(block);
}
