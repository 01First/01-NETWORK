// Identity helpers: immutable 01 ID, rotatable signing and KEM keys.
import { keygen, kemKeygen, identityId, validatorAddress, random, hex, sign } from './crypto.mjs';
import { eventBody, signEvent, approvalDigest } from './events.mjs';

export function createIdentity({ alg = 1, salt = hex(random(16)), displayName = null } = {}) {
  const signing = keygen(alg);
  const kem = kemKeygen();
  const id = identityId({ alg, publicKey: signing.publicKey, salt });
  return {
    id,
    alg,
    publicKey: signing.publicKey,
    secretKey: signing.secretKey,
    kemPublicKey: kem.publicKey,
    kemSecretKey: kem.secretKey,
    salt,
    displayName,
  };
}

export function createValidator(alg = 1) {
  const signing = keygen(alg);
  return { ...signing, address: validatorAddress({ alg, publicKey: signing.publicKey }) };
}

export function registerEvent(chainId, identity, timestamp) {
  const body = eventBody({
    type: 'identity.register',
    identity: identity.id,
    actor: identity.id,
    seq: 0,
    timestamp,
    payload: {
      alg: identity.alg,
      public_key: identity.publicKey,
      kem_public_key: identity.kemPublicKey,
      salt: identity.salt,
    },
  });
  return signEvent(chainId, body, identity.secretKey, identity.alg);
}

export function ownerEvent(chainId, identity, seq, type, timestamp, payload = {}) {
  const body = eventBody({ type, identity: identity.id, actor: identity.id, seq, timestamp, payload });
  return signEvent(chainId, body, identity.secretKey, identity.alg);
}

export function actorEvent(chainId, actor, targetId, type, timestamp, payload = {}) {
  const body = eventBody({ type, identity: targetId, actor: actor.id, seq: 0, timestamp, payload });
  return signEvent(chainId, body, actor.secretKey, actor.alg);
}

export function makeApproval(chainId, heir, targetId, deathProofHash) {
  return {
    heir: heir.id,
    signature: sign(heir.alg, approvalDigest(chainId, targetId, deathProofHash), heir.secretKey),
  };
}
